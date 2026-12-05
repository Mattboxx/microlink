/**
 * @file ml_derp.c
 * @brief Unified DERP I/O Task + Connection Management
 *
 * Single task handles BOTH reading and writing to DERP TLS connection.
 * This eliminates the need for a TLS mutex since only one task touches
 * the SSL context. Matches v1's single-threaded DERP model.
 *
 * Architecture:
 * - Poll for incoming DERP frames (TLS read) every iteration
 * - Drain TX queue between reads (TLS write)
 * - No mutex needed — single task owns the SSL context exclusively
 *
 * Backpressure strategy (from tailscaled):
 * When queue is full, dequeue oldest packet and retry up to 3 times.
 * If still full, drop the new packet.
 *
 * Reference: tailscale/wgengine/magicsock/derp.go (runDerpWriter)
 *            tailscale/derp/derphttp/derphttp_client.go
 */

#include "microlink_internal.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_random.h"
#include "esp_crt_bundle.h"
#include "ml_tls_distrust.h"
#include "lwip/sockets.h"
#include "lwip/netdb.h"
#include "mbedtls/net_sockets.h"
#include "mbedtls/error.h"
#include "nacl_box.h"
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>

static const char *TAG = "ml_derp";

/* Timeout for DERP connection handshake operations */
#define DERP_CONNECT_TIMEOUT_MS  10000

/* ============================================================================
 * Custom BIO callbacks for non-blocking TLS I/O
 *
 * These wrap lwIP recv/send with guaranteed timeout behavior.
 * We don't trust mbedtls_net_recv_timeout on lwIP because lwIP's select()
 * can sometimes block indefinitely on ESP32.
 * ========================================================================== */

/**
 * Custom recv with timeout for mbedtls BIO.
 * Uses SO_RCVTIMEO on the socket as the timeout mechanism (simpler than select).
 * Returns bytes read, or MBEDTLS_ERR_SSL_TIMEOUT, MBEDTLS_ERR_SSL_WANT_READ.
 */
static int ml_derp_bio_recv_timeout(void *ctx, unsigned char *buf, size_t len,
                                      uint32_t timeout) {
    int fd = *(int *)ctx;
    if (fd < 0) return MBEDTLS_ERR_NET_INVALID_CONTEXT;

    /* Set SO_RCVTIMEO to the requested timeout.
     * If timeout is 0 (mbedTLS default = "no timeout"), use 10s as a sane
     * default to avoid indefinite blocking on AT sockets. */
    uint32_t effective_timeout = (timeout > 0) ? timeout : DERP_CONNECT_TIMEOUT_MS;
    struct timeval tv;
    tv.tv_sec = effective_timeout / 1000;
    tv.tv_usec = (effective_timeout % 1000) * 1000;
    ml_setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    int ret = (int)ml_read_sock(fd, buf, len);
    if (ret < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return MBEDTLS_ERR_SSL_TIMEOUT;
        }
        if (errno == EPIPE || errno == ECONNRESET) {
            return MBEDTLS_ERR_NET_CONN_RESET;
        }
        if (errno == EINTR) {
            return MBEDTLS_ERR_SSL_WANT_READ;
        }
        return MBEDTLS_ERR_NET_RECV_FAILED;
    }
    return ret;
}

/**
 * Custom send for mbedtls BIO.
 */
static int ml_derp_bio_send(void *ctx, const unsigned char *buf, size_t len) {
    int fd = *(int *)ctx;
    if (fd < 0) return MBEDTLS_ERR_NET_INVALID_CONTEXT;

    int ret = (int)ml_write_sock(fd, buf, len);
    if (ret < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return MBEDTLS_ERR_SSL_WANT_WRITE;
        }
        if (errno == EPIPE || errno == ECONNRESET) {
            return MBEDTLS_ERR_NET_CONN_RESET;
        }
        if (errno == EINTR) {
            return MBEDTLS_ERR_SSL_WANT_WRITE;
        }
        return MBEDTLS_ERR_NET_SEND_FAILED;
    }
    return ret;
}

/* DERP frame types */
#define DERP_FRAME_SERVER_KEY   0x01
#define DERP_FRAME_CLIENT_INFO  0x02
#define DERP_FRAME_SERVER_INFO  0x03
#define DERP_FRAME_SEND_PACKET  0x04
#define DERP_FRAME_RECV_PACKET  0x05
#define DERP_FRAME_KEEP_ALIVE   0x06
#define DERP_FRAME_NOTE_PREFERRED 0x07
#define DERP_FRAME_PEER_GONE    0x08
#define DERP_FRAME_PING         0x12
#define DERP_FRAME_PONG         0x13
#define DERP_PEER_GONE_NOT_HERE 0x01    /* PeerGone reason: the relay does not know the peer */

#if ML_DERP_AUX
static void derp_away_note(const uint8_t *key, uint64_t now);
/* Which auxiliary relay a connection is (-1: the home one). */
static int derp_aux_slot(const microlink_t *ml, const ml_derp_conn_t *c)
{
    for (int i = 0; i < ML_DERP_AUX_N; i++) if (c == &ml->derp_aux[i]) return i;
    return -1;
}
#endif

/* DISCO magic bytes: "TS" + sparkles emoji UTF-8 */
static const uint8_t DISCO_MAGIC[6] = { 'T', 'S', 0xf0, 0x9f, 0x92, 0xac };

/* ============================================================================
 * TLS Read/Write Helpers
 * ========================================================================== */

/**
 * Read exactly `len` bytes via TLS with timeout and WANT_READ retry.
 * Returns number of bytes read on success, -1 on error, -2 on timeout.
 */
static int derp_tls_read_all(ml_derp_conn_t *c, uint8_t *data, size_t len, int timeout_ms) {
    size_t received = 0;
    uint64_t start_ms = ml_get_time_ms();

    while (received < len) {
        if (timeout_ms > 0 && (ml_get_time_ms() - start_ms) > (uint64_t)timeout_ms) {
            ESP_LOGW(TAG, "derp_tls_read_all timeout (%d/%d bytes in %dms)",
                     (int)received, (int)len, timeout_ms);
            return -2;
        }

        int ret = mbedtls_ssl_read(&c->ssl, data + received, len - received);
        if (ret < 0) {
            if (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE ||
                ret == MBEDTLS_ERR_SSL_TIMEOUT) {
                vTaskDelay(pdMS_TO_TICKS(10));
                continue;
            }
            if (ret == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) {
                ESP_LOGW(TAG, "DERP server closed connection");
                return -1;
            }
            ESP_LOGE(TAG, "TLS read failed: -0x%04x", -ret);
            return -1;
        }
        if (ret == 0) {
            ESP_LOGW(TAG, "TLS connection closed by peer (%d/%d bytes)",
                     (int)received, (int)len);
            return -1;
        }
        received += ret;
    }
    return (int)received;
}

/**
 * Read a DERP frame header (5 bytes: type + 4-byte BE length) with timeout.
 */
static esp_err_t derp_recv_frame_header(ml_derp_conn_t *c, uint8_t *type,
                                          uint32_t *len, int timeout_ms) {
    uint8_t header[5];
    int ret = derp_tls_read_all(c, header, 5, timeout_ms);
    if (ret < 0) {
        return (ret == -2) ? ESP_ERR_TIMEOUT : ESP_FAIL;
    }

    *type = header[0];
    *len = ((uint32_t)header[1] << 24) |
           ((uint32_t)header[2] << 16) |
           ((uint32_t)header[3] << 8) |
           (uint32_t)header[4];

    return ESP_OK;
}

/**
 * Write exactly `len` bytes via TLS with WANT_WRITE retry.
 * Returns bytes written on success, -1 on error.
 * No mutex needed — called only from the DERP I/O task.
 */
static int derp_tls_write_all(ml_derp_conn_t *c, const uint8_t *data, size_t len) {
    size_t written = 0;
    int retries = 0;
    /* 300 * 10ms = 3s max (was 1s). A full TLS send buffer under a burst is
     * BACKPRESSURE, not a dead link — the canonical Tailscale DERP client never
     * tears down on a slow write (Go blocks). Here the timeout forces a full
     * reconnect (a half-written frame desyncs the TLS stream and can't be
     * continued), which drops ALL relayed traffic for ~1.5s + reconnect — far
     * worse than just waiting for the buffer to drain. A genuinely dead link
     * still returns a REAL mbedtls error (not WANT_WRITE) and tears down at
     * once via the ESP_LOGE path below; only buffer-full congestion rides the
     * 3s budget. Each retry vTaskDelay(10ms)s, so the IDLE/TWDT never starve.
     * Cost: up to 3s of delayed RX servicing under sustained congestion, which
     * only delays (never drops) incoming frames — TCP buffers them. */
    const int max_retries = 300;

    while (written < len) {
        int ret = mbedtls_ssl_write(&c->ssl, data + written, len - written);
        if (ret < 0) {
            if (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE ||
                ret == MBEDTLS_ERR_SSL_TIMEOUT) {
                vTaskDelay(pdMS_TO_TICKS(10));
                if (++retries > max_retries) {
                    ESP_LOGW(TAG, "TLS write timeout after %d retries", retries);
                    return -1;
                }
                continue;
            }
            ESP_LOGE(TAG, "TLS write failed: -0x%04x", -ret);
            return -1;
        }
        written += ret;
        retries = 0;
    }
    return (int)written;
}

/* Write a complete DERP frame via TLS.
 * Header + payload go out as ONE buffer / one write so the 5-byte header never
 * becomes its own tiny TCP segment (which, with the prior two-write split,
 * fragmented every frame and fed the Nagle stall). 2026-05-27. */
static int derp_write_frame(ml_derp_conn_t *c, uint8_t type,
                             const uint8_t *payload, uint32_t len) {
    uint32_t total = 5 + len;
    uint8_t *buf = ml_psram_malloc(total);
    if (!buf) return -1;
    buf[0] = type;
    buf[1] = (len >> 24) & 0xFF;
    buf[2] = (len >> 16) & 0xFF;
    buf[3] = (len >> 8) & 0xFF;
    buf[4] = len & 0xFF;
    if (len > 0 && payload) memcpy(buf + 5, payload, len);
    int ret = derp_tls_write_all(c, buf, total);
    free(buf);
    return ret < 0 ? -1 : 0;
}

/* Send a packet to a peer via DERP.
 * Builds the whole SendPacket frame [5-byte header][32-byte dest key][payload]
 * in ONE buffer and writes it once — single TLS record, single TCP segment, no
 * tiny-header fragment. (Bypasses derp_write_frame to avoid a second alloc+copy
 * on this hot path.) 2026-05-27. */
static int derp_send_packet(ml_derp_conn_t *c, const uint8_t *dest_key,
                              const uint8_t *data, size_t len) {
    uint32_t body = 32 + (uint32_t)len;          /* dest key + payload */
    uint32_t total = 5 + body;                    /* + DERP frame header */
    uint8_t *frame = ml_psram_malloc(total);
    if (!frame) return -1;

    frame[0] = DERP_FRAME_SEND_PACKET;
    frame[1] = (body >> 24) & 0xFF;
    frame[2] = (body >> 16) & 0xFF;
    frame[3] = (body >> 8) & 0xFF;
    frame[4] = body & 0xFF;
    memcpy(frame + 5, dest_key, 32);
    memcpy(frame + 5 + 32, data, len);

    int ret = derp_tls_write_all(c, frame, total);
    if (ret >= 0) ret = 0;
    if (ret < 0) {
        ESP_LOGW(TAG, "derp_send_packet FAILED: dest=%02x%02x%02x%02x len=%d",
                 dest_key[0], dest_key[1], dest_key[2], dest_key[3], (int)len);
    }
    free(frame);
    return ret;
}

/* ============================================================================
 * DERP Frame Reading and Dispatch (runs on DERP I/O task)
 * ========================================================================== */

/* Packet classification */
typedef enum {
    PKT_DISCO,
    PKT_STUN,
    PKT_WIREGUARD,
    PKT_UNKNOWN,
} pkt_type_t;

static pkt_type_t classify_packet(const uint8_t *data, size_t len) {
    if (len >= 20 && (data[0] == 0x00 || data[0] == 0x01) && data[1] == 0x01) {
        return PKT_STUN;
    }
    if (len >= 62 && memcmp(data, DISCO_MAGIC, 6) == 0) {
        return PKT_DISCO;
    }
    if (len >= 4) {
        return PKT_WIREGUARD;
    }
    return PKT_UNKNOWN;
}

static void route_derp_packet(microlink_t *ml, uint8_t *data, size_t len,
                               const uint8_t *src_pubkey) {
    pkt_type_t type = classify_packet(data, len);

    ml_rx_packet_t pkt = {
        .data = data,
        .len = len,
        .via_derp = true,
    };
    memcpy(pkt.src_pubkey, src_pubkey, 32);
#if defined(TSR_PERF_PROFILE) && TSR_PERF_PROFILE
    pkt.enq_us = esp_timer_get_time();
#endif

    QueueHandle_t target = (type == PKT_DISCO) ? ml->disco_rx_queue : ml->wg_rx_queue;
    BaseType_t queued = (type == PKT_DISCO) ? xQueueSend(target, &pkt, 0) : ml_wg_rx_enqueue(ml, &pkt);
    if (queued != pdTRUE) {
        /* Download-direction RX drop: frames arrive faster than the consumer
         * (wg_rx_queue depth) can decrypt/forward. Rate-limited so a flood
         * doesn't itself spam the SD recorder. */
        static uint32_t derp_rx_drops = 0;
        if (target == ml->wg_rx_queue)
            ml_count_wg_rx_queue_drop();
        if ((++derp_rx_drops & 0x1F) == 1)
            ESP_LOGW(TAG, "DERP-RX queue full: dropped %lu (type=%d)",
                     (unsigned long)derp_rx_drops, (int)type);
        free(data);
    } else if (target == ml->wg_rx_queue) {
        xSemaphoreGive(ml->wg_rx_wake);   /* wake wg_mgr now, not at its next 10 ms poll */
    }
}

/* Dispatch a received DERP frame */
static void dispatch_derp_frame(microlink_t *ml, ml_derp_conn_t *c, uint8_t frame_type,
                                 uint8_t *src_key, uint8_t *payload, size_t payload_len) {
    switch (frame_type) {
    case DERP_FRAME_RECV_PACKET:
        if (payload) {
            ESP_LOGD(TAG, "DERP RecvPacket: %d bytes from %02x%02x%02x%02x, hdr=%02x",
                     (int)payload_len,
                     src_key[0], src_key[1], src_key[2], src_key[3],
                     payload_len > 0 ? payload[0] : 0xFF);
#if ML_DERP_AUX
            int slot = derp_aux_slot(ml, c);
            if (slot >= 0) ml->derp_aux_used_s[slot] = (uint32_t)(ml_get_time_ms() / 1000);
#endif
            route_derp_packet(ml, payload, payload_len, src_key);
            return;  /* payload ownership transferred */
        }
        break;

    case DERP_FRAME_KEEP_ALIVE:
        ESP_LOGD(TAG, "DERP KeepAlive received");
        break;

    case DERP_FRAME_PING:
        /* Answer through the writer task: this is the reader task, and two
         * tasks writing one TLS session corrupt it (one reader plus one
         * writer is the supported model). Only the home relay is answered;
         * Tailscale's relays do not ping clients anyway. */
        if (payload && payload_len > 0 && payload_len <= 64 && c == &ml->derp && ml->derp_tx_queue) {
            uint8_t *data = ml_psram_malloc(payload_len);
            if (data) {
                memcpy(data, payload, payload_len);
                ml_derp_tx_item_t item = { .data = data, .len = payload_len, .frame_type = DERP_FRAME_PONG };
                if (xQueueSendToFront(ml->derp_tx_queue, &item, 0) != pdTRUE) free(data);
            }
        }
        break;

    case DERP_FRAME_PONG:
        ESP_LOGD(TAG, "DERP PONG received");
        break;

    case DERP_FRAME_PEER_GONE:
        if (payload && payload_len >= 32) {
            uint8_t reason = payload_len > 32 ? payload[32] : 0;
            ESP_LOGI(TAG, "DERP PeerGone: %02x%02x%02x%02x (reason %u%s)",
                     payload[0], payload[1], payload[2], payload[3], (unsigned)reason,
                     c == &ml->derp ? "" : ", auxiliary relay");
#if ML_DERP_AUX
            /* Our home relay does not know the peer: it is connected to
             * another region; packets for it now go there. */
            if (reason == DERP_PEER_GONE_NOT_HERE && c == &ml->derp)
                derp_away_note(payload, ml_get_time_ms());
#endif
        }
        break;

    default:
        ESP_LOGD(TAG, "DERP frame type 0x%02x ignored (%d bytes)",
                 frame_type, (int)payload_len);
        break;
    }

    if (payload) free(payload);
}

/* Wait until the relay socket has bytes instead of sleeping a whole tick
 * (pdMS_TO_TICKS(5) is 0 at 100 Hz: those waits spun), so a relayed packet is
 * read as soon as it arrives. The bound keeps the reader quick to park when
 * the writer tears the connection down (the writer waits up to 200 ms).
 * Returns select()'s result; without a socket, or on failure, sleeps one
 * tick and returns -1. */
#define DERP_RX_IDLE_WAIT_US 20000
static int derp_wait_readable(ml_derp_conn_t *c, long us)
{
    int fd = c->sockfd;
    if (fd < 0 || !c->connected) {
        vTaskDelay(pdMS_TO_TICKS(10));
        return -1;
    }
    fd_set rd;
    FD_ZERO(&rd);
    FD_SET(fd, &rd);
    struct timeval tv = { .tv_sec = 0, .tv_usec = us };
    int rc = ml_select_fds(fd + 1, &rd, NULL, NULL, &tv);
    if (rc < 0) vTaskDelay(pdMS_TO_TICKS(10));   /* select failed: never hot-spin */
    return rc;
}

/**
 * Try to read one DERP frame.
 * Uses mbedtls recv_timeout (100ms) so ssl_read never blocks indefinitely.
 * Returns: 1 = frame read and dispatched, 0 = timeout (no data), <0 = error
 */
static int poll_derp_read(microlink_t *ml, ml_derp_conn_t *c) {
    if (!c->connected || c->sockfd < 0) return -1;

    /* Read 5-byte frame header.
     * SO_RCVTIMEO=100ms ensures read() returns within 100ms if no data. */
    uint8_t header[5];
    int n = mbedtls_ssl_read(&c->ssl, header, 5);
    if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE ||
        n == MBEDTLS_ERR_SSL_TIMEOUT) {
        return 0;  /* No data available / timeout */
    }
    if (n == 0) {
        /* The relay closed the TLS session: reconnect now. Treating it as "no
         * data" left the reader polling a closed socket until the 90 s
         * silence watchdog (and, waiting with select(), spinning). */
        ESP_LOGW(TAG, "DERP server closed the connection");
        return -1;
    }
    if (n < 0) {
        ESP_LOGW(TAG, "DERP header read returned %d (0x%04x)", n, -n);
        return n;
    }
    /* mbedtls_ssl_read() never crosses a TLS record, and the server's records
     * do not follow DERP frame boundaries: a header split across two records
     * is normal stream data, not an error that should drop the relay. */
    size_t got = (size_t)n;
    uint64_t header_start = ml_get_time_ms();
    while (got < sizeof header) {
        if (ml_get_time_ms() - header_start > 5000) {
            ESP_LOGW(TAG, "DERP header timeout at %u/5 bytes", (unsigned)got);
            return -1;
        }
        n = mbedtls_ssl_read(&c->ssl, header + got, sizeof header - got);
        if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE ||
            n == MBEDTLS_ERR_SSL_TIMEOUT) {
            derp_wait_readable(c, DERP_RX_IDLE_WAIT_US);
            continue;
        }
        if (n <= 0) {
            ESP_LOGW(TAG, "DERP header read error: %d (0x%04x) at %u/5 bytes",
                     n, n < 0 ? -n : 0, (unsigned)got);
            return n < 0 ? n : -1;
        }
        got += (size_t)n;
    }

    uint8_t frame_type = header[0];
    uint32_t len = (header[1] << 24) | (header[2] << 16) | (header[3] << 8) | header[4];

    uint8_t src_key[32] = {0};
    uint8_t *payload = NULL;
    size_t payload_len = 0;

    if (len == 0) {
        if (frame_type != DERP_FRAME_RECV_PACKET)
            dispatch_derp_frame(ml, c, frame_type, src_key, NULL, 0);
        return 1;
    }

    if (len > 65536) {
        ESP_LOGW(TAG, "DERP frame too large: %lu", (unsigned long)len);
        return -1;
    }

    /* Read frame payload - we already got the header so payload should follow.
     * Use longer timeout (2s) since we KNOW data is coming. */
    uint8_t *buf = ml_psram_malloc(len);
    if (!buf) return -1;

    size_t total_read = 0;
    uint64_t payload_start = ml_get_time_ms();
    while (total_read < len) {
        /* Safety timeout: 5 seconds for payload */
        if (ml_get_time_ms() - payload_start > 5000) {
            ESP_LOGW(TAG, "DERP payload timeout at %d/%lu bytes",
                     (int)total_read, (unsigned long)len);
            free(buf);
            return -1;
        }
        n = mbedtls_ssl_read(&c->ssl, buf + total_read, len - total_read);
        if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE ||
            n == MBEDTLS_ERR_SSL_TIMEOUT) {
            derp_wait_readable(c, DERP_RX_IDLE_WAIT_US);
            continue;
        }
        if (n <= 0) {
            ESP_LOGW(TAG, "DERP payload read error: %d (0x%04x) at %d/%lu bytes",
                     n, n < 0 ? -n : 0, (int)total_read, (unsigned long)len);
            free(buf);
            return n < 0 ? n : -1;   /* 0 = the relay closed the session */
        }
        total_read += n;
    }

    /* For RecvPacket (0x05): first 32 bytes are sender's public key */
    if (frame_type == DERP_FRAME_RECV_PACKET) {
        if (len <= sizeof src_key) {
            free(buf);
            return 1;
        }
        /* Shift the packet to the start of the same buffer: no second
         * allocation, copy and free per relayed packet. */
        memcpy(src_key, buf, 32);
        memmove(buf, buf + 32, len - 32);
        payload = buf;
        payload_len = len - 32;
    } else {
        payload = buf;
        payload_len = len;
    }

    dispatch_derp_frame(ml, c, frame_type, src_key, payload, payload_len);
    return 1;
}

/* ============================================================================
 * DERP TX Queue Processing
 * ========================================================================== */

/* Queue a packet for DERP TX with backpressure */
esp_err_t ml_derp_queue_send(microlink_t *ml, const uint8_t *dest_key,
                              const uint8_t *data, size_t len) {
    if (!ml || !dest_key || !data || len == 0) return ESP_ERR_INVALID_ARG;

    /* Relay buffer goes to SPIRAM (not DMA, not latency-critical): with a
     * deeper TX queue this can hold ~64 × ~1.3KB in-flight — keep it off the
     * chronically-tight internal DRAM. Freed with plain free() (heap_caps). */
    uint8_t *pkt_data = ml_psram_malloc(len);
    if (!pkt_data) return ESP_ERR_NO_MEM;
    memcpy(pkt_data, data, len);

    ml_derp_tx_item_t item = {
        .data = pkt_data,
        .len = len,
        .frame_type = DERP_FRAME_SEND_PACKET,
    };
    memcpy(item.dest_pubkey, dest_key, 32);

    /* WG handshake packets (type 1=init, 2=response) get priority — front of queue.
     * This ensures handshake responses aren't delayed behind DISCO pings. */
    bool is_wg_handshake = (len >= 4 && (data[0] == 0x01 || data[0] == 0x02));

    /* Try to send to queue */
    if ((is_wg_handshake ? xQueueSendToFront(ml->derp_tx_queue, &item, 0)
                         : xQueueSend(ml->derp_tx_queue, &item, 0)) == pdTRUE) {
        return ESP_OK;
    }

    /* Queue full - backpressure: drop oldest, retry up to 3 times */
    for (int i = 0; i < 3; i++) {
        ml_derp_tx_item_t dropped;
        if (xQueueReceive(ml->derp_tx_queue, &dropped, 0) == pdTRUE) {
            free(dropped.data);  /* Drop oldest */
        }
        if (xQueueSend(ml->derp_tx_queue, &item, 0) == pdTRUE) {
            return ESP_OK;
        }
    }

    /* Still full after 3 attempts, drop new packet (upload-direction loss:
     * forwarded packets enqueued faster than the DERP task can TLS-write). */
    static uint32_t derp_tx_drops = 0;
    if ((++derp_tx_drops & 0x1F) == 1)
        ESP_LOGW(TAG, "DERP-TX queue full: dropped %lu", (unsigned long)derp_tx_drops);
    free(pkt_data);
    return ESP_ERR_TIMEOUT;
}

/* ============================================================================
 * Auxiliary relay: peers homed on another DERP region
 *
 * A relay delivers only to clients connected to it (or to its own region's
 * mesh). For a peer homed elsewhere it drops the packet and answers a disco
 * packet with PeerGone "not here"; the reference client writes to the peer's
 * home region over another connection (magicsock derpWriteChanForRegion) and
 * closes it after 60 s idle. Here a peer the home relay reported missing is
 * noted as away for a while; its packets go over an auxiliary connection to
 * its home region (up to ML_DERP_AUX_N regions at once), opened on demand by
 * the writer task and read by the reader task. With ML_DERP_AUX_BY_REGION a
 * peer whose netmap home region is another one takes that route at once, as
 * the reference client does: the relay reports a missing peer only for a
 * disco packet, and drops a WireGuard handshake silently. Peers on our own
 * region or of unknown region are unaffected, and nothing is opened unless
 * a packet goes to a peer homed elsewhere.
 * ========================================================================== */
#if ML_DERP_AUX

#define DERP_AWAY_SLOTS      8
#define DERP_AWAY_TTL_MS     300000u   /* then the home relay is tried again */
#define DERP_AUX_IDLE_MS     60000u    /* reference client: derpInactiveCleanupTime */
#define DERP_AUX_SWITCH_MS   10000u    /* a busy auxiliary relay keeps its region */
#define DERP_AUX_RETRY_MS    30000u    /* after a failed connect to a region */

static esp_err_t derp_open(microlink_t *ml, ml_derp_conn_t *c, const char *derp_host, int derp_port,
                           const ml_derp_node_t *derp_node, unsigned region, bool home);
static void derp_conn_close(ml_derp_conn_t *c);

typedef struct { uint8_t key[32]; uint64_t until_ms; } derp_away_t;
static derp_away_t s_away[DERP_AWAY_SLOTS];
static portMUX_TYPE s_away_mux = portMUX_INITIALIZER_UNLOCKED;
static volatile bool s_away_any;      /* a peer was ever noted: the hot path skips the table until then */
static uint16_t s_aux_failed_region;   /* writer task only */
static uint64_t s_aux_failed_ms;
static uint8_t s_aux_pick;             /* node of the region to dial (moves on failure) */

/* The home relay said the peer is not connected to it (reader task). */
static void derp_away_note(const uint8_t *key, uint64_t now)
{
    int slot = 0;
    taskENTER_CRITICAL(&s_away_mux);
    for (int i = 0; i < DERP_AWAY_SLOTS; i++) {
        if (!memcmp(s_away[i].key, key, 32)) { slot = i; break; }
        if (s_away[i].until_ms < s_away[slot].until_ms) slot = i;   /* else the oldest */
    }
    memcpy(s_away[slot].key, key, 32);
    s_away[slot].until_ms = now + DERP_AWAY_TTL_MS;
    taskEXIT_CRITICAL(&s_away_mux);
    s_away_any = true;
}

static inline bool derp_away(const uint8_t *key, uint64_t now)
{
    bool away = false;
    if (!s_away_any) return false;
    taskENTER_CRITICAL(&s_away_mux);
    for (int i = 0; i < DERP_AWAY_SLOTS && !away; i++)
        away = s_away[i].until_ms > now && !memcmp(s_away[i].key, key, 32);
    taskEXIT_CRITICAL(&s_away_mux);
    return away;
}

/* Which auxiliary relay a packet for an away peer goes out on (pure).
 * region: the peer's home region (0 = unknown); per slot: up, the region it
 * is connected to, and how long since it last carried a packet. Returns the
 * slot (*open: connect it to region first; a free slot, else the one idle
 * longest, if idle for DERP_AUX_SWITCH_MS), or -1 for the home relay, which
 * also covers "not possible now". */
static int derp_route_pick(uint16_t region, uint16_t home, int slots, const bool up[], const uint16_t aux_region[],
                           const uint64_t idle_ms[], uint16_t failed_region, uint64_t since_fail_ms, bool *open)
{
    *open = false;
    if (!region || region == home) return -1;
    for (int i = 0; i < slots; i++) if (up[i] && aux_region[i] == region) return i;
    if (failed_region == region && since_fail_ms < DERP_AUX_RETRY_MS) return -1;
    int pick = -1;
    for (int i = 0; i < slots && pick < 0; i++) if (!up[i]) pick = i;
    for (int i = 0; i < slots && !(pick >= 0 && !up[pick]); i++)
        if (idle_ms[i] >= DERP_AUX_SWITCH_MS && (pick < 0 || idle_ms[i] > idle_ms[pick])) pick = i;
    *open = pick >= 0;
    return pick;   /* -1: every relay busy with another region */
}

/* A peer's home region from the peer table (0 = unknown). Scanned per relayed
 * packet with ML_DERP_AUX_BY_REGION (a short memcmp walk, small next to the
 * TLS record), else only for away peers. */
static uint16_t derp_peer_region(microlink_t *ml, const uint8_t *key)
{
    for (int i = 0; i < ml->peer_count && i < ML_MAX_PEERS; i++)
        if (!memcmp(ml->peers[i].public_key, key, 32)) return ml->peers[i].derp_region;
    return 0;
}

static void derp_aux_close(microlink_t *ml, int slot, const char *why)
{
    ESP_LOGI(TAG, "Closing the relay of region %u (%s)", (unsigned)ml->derp_aux_region[slot], why);
    ml->derp_aux[slot].connected = false;
    for (int i = 0; i < 20 && !ml->derp_aux[slot].rx_parked; i++) vTaskDelay(pdMS_TO_TICKS(10));
    derp_conn_close(&ml->derp_aux[slot]);
    ml->derp_aux_region[slot] = 0;
}

/* Connect an auxiliary relay to a region: one node per attempt (the next
 * one after a failure), so the writer is held up by at most one connect. */
static bool derp_aux_open(microlink_t *ml, int slot, uint16_t region)
{
    for (int i = 0; i < ml->derp_region_count; i++) {
        const ml_derp_region_t *r = &ml->derp_regions[i];
        if (r->region_id != region) continue;
        int usable = 0;
        for (int k = 0; k < r->node_count; k++) usable += !r->nodes[k].stun_only && r->nodes[k].hostname[0];
        int skip = usable ? s_aux_pick % usable : 0;
        for (int k = 0; k < r->node_count; k++) {
            const ml_derp_node_t *n = &r->nodes[k];
            if (n->stun_only || !n->hostname[0] || skip-- > 0) continue;
            if (derp_open(ml, &ml->derp_aux[slot], n->hostname, n->derp_port > 0 ? n->derp_port : ML_DERP_PORT,
                          n, region, false) != ESP_OK) {
                s_aux_pick++;
                return false;
            }
            ml->derp_aux_region[slot] = region;
            ml->derp_aux_used_s[slot] = (uint32_t)(ml_get_time_ms() / 1000);
            ml->derp_aux_opens++;
            return true;
        }
        return false;
    }
    return false;
}

/* The connection a packet for this peer goes out on (writer task). */
static ml_derp_conn_t *derp_conn_for(microlink_t *ml, const uint8_t *key)
{
    uint64_t now = ml_get_time_ms();
#if ML_DERP_AUX_BY_REGION
    uint16_t region = derp_peer_region(ml, key);
    if (!region || region == ml->derp_home_region) return &ml->derp;
#else
    if (!derp_away(key, now)) return &ml->derp;
    uint16_t region = derp_peer_region(ml, key);
#endif
    bool up[ML_DERP_AUX_N];
    uint16_t regions[ML_DERP_AUX_N];
    uint64_t idle[ML_DERP_AUX_N];
    for (int i = 0; i < ML_DERP_AUX_N; i++) {
        uint64_t used = (uint64_t)ml->derp_aux_used_s[i] * 1000u;
        up[i] = ml->derp_aux[i].connected;
        regions[i] = ml->derp_aux_region[i];
        idle[i] = now > used ? now - used : 0;
    }
    bool open;
    int slot = derp_route_pick(region, ml->derp_home_region, ML_DERP_AUX_N, up, regions, idle,
                               s_aux_failed_region, now - s_aux_failed_ms, &open);
    if (slot < 0) return &ml->derp;
    if (open) {
        if (ml->derp_aux[slot].sockfd >= 0) derp_aux_close(ml, slot, up[slot] ? "another region needs it" : "broken");
        if (!derp_aux_open(ml, slot, region)) {
            s_aux_failed_region = region;
            s_aux_failed_ms = ml_get_time_ms();
            return &ml->derp;
        }
    }
    ml->derp_aux_used_s[slot] = (uint32_t)(ml_get_time_ms() / 1000);
    return &ml->derp_aux[slot];
}

/* Close an auxiliary relay when idle, silent, broken by the reader, or
 * its region became our home (writer task). */
static void derp_aux_maintain(microlink_t *ml, uint64_t now)
{
    for (int i = 0; i < ML_DERP_AUX_N; i++) {
        ml_derp_conn_t *a = &ml->derp_aux[i];
        if (a->sockfd < 0) continue;
        uint64_t used = (uint64_t)ml->derp_aux_used_s[i] * 1000u;
        if (!a->connected) derp_aux_close(ml, i, "connection lost");
        else if (now > used && now - used > DERP_AUX_IDLE_MS) derp_aux_close(ml, i, "idle");
        else if (a->last_recv_ms && now > a->last_recv_ms && now - a->last_recv_ms > ML_DERP_STALE_MS)
            derp_aux_close(ml, i, "silent");
        else if (ml->derp_aux_region[i] == ml->derp_home_region) derp_aux_close(ml, i, "now the home region");
    }
}

#endif /* ML_DERP_AUX */

/* Wait until a relay socket has bytes (bounded), for the reader task. */
static int derp_wait_readable_any(microlink_t *ml, long us)
{
    int fds[1 + ML_DERP_AUX_N] = { ml->derp.connected ? ml->derp.sockfd : -1 };
#if ML_DERP_AUX
    for (int i = 0; i < ML_DERP_AUX_N; i++) fds[1 + i] = ml->derp_aux[i].connected ? ml->derp_aux[i].sockfd : -1;
#endif
    fd_set rd;
    FD_ZERO(&rd);
    int maxfd = -1;
    for (int i = 0; i < 1 + ML_DERP_AUX_N; i++) {
        if (fds[i] < 0) continue;
        FD_SET(fds[i], &rd);
        if (fds[i] > maxfd) maxfd = fds[i];
    }
    if (maxfd < 0) {
        vTaskDelay(pdMS_TO_TICKS(10));
        return -1;
    }
    struct timeval tv = { .tv_sec = 0, .tv_usec = us };
    int rc = ml_select_fds(maxfd + 1, &rd, NULL, NULL, &tv);
    if (rc < 0) vTaskDelay(pdMS_TO_TICKS(10));   /* select failed: never hot-spin */
    return rc;
}

/* ============================================================================
 * Unified DERP I/O Task
 * ========================================================================== */

/* RX frame counter: incremented by the reader task (ml_derp_rx_task), read by
 * the writer task's heartbeat/status logs. File-scope so both tasks see it. */
static volatile uint32_t s_derp_frames_rx = 0;

/* Rest policy of the relay tasks (pure; host-tested): after
 * ML_DERP_MAX_BUSY_MS of uninterrupted work, a 10 ms rest lets lower tasks
 * run; a pass that found nothing to do restarts the window. */
static bool derp_must_rest(bool worked, uint64_t now_ms, uint64_t *busy_since_ms)
{
    if (!worked) { *busy_since_ms = 0; return false; }
    if (!*busy_since_ms) { *busy_since_ms = now_ms ? now_ms : 1; return false; }
    if (now_ms - *busy_since_ms < ML_DERP_MAX_BUSY_MS) return false;
    *busy_since_ms = 0;
    return true;
}

void ml_derp_tx_task(void *arg) {
    microlink_t *ml = (microlink_t *)arg;
    ESP_LOGI(TAG, "DERP I/O task started (Core %d)", xPortGetCoreID());

    uint32_t frames_tx = 0;
    uint64_t tx_busy_since = 0;
    uint64_t last_status_ms = 0;
    uint32_t loop_count = 0;
    uint64_t last_heartbeat_ms = 0;
    uint64_t connected_since_ms = 0;
    bool verbose_phase = false;  /* verbose logging for first 15s after connect */

    /* #33: persistent reconnect state. derp_wanted latches once a connect
     * has ever been requested — from then on a disconnected relay is a fault
     * to recover from, not an idle state to park in. */
    bool derp_wanted = false;
    uint64_t derp_next_retry_ms = 0;
    uint32_t derp_backoff_ms = ML_DERP_RETRY_MIN_MS;

    while (!(xEventGroupGetBits(ml->events) & ML_EVT_SHUTDOWN_REQUEST)) {
        loop_count++;
        uint64_t loop_start = ml_get_time_ms();

        /* Liveness stamp for external diagnostics: refreshed every loop so
         * the age stays small while the task runs and climbs without bound
         * the instant it blocks in a socket call. */
        ml->derp_last_heartbeat_ms = loop_start;

        /* Unconditional heartbeat - proves task is alive. Was ESP_LOGW so
         * it would survive any default-log-level filter while debugging
         * the DERP-stall issue; now downgraded to INFO since the /log
         * ring + /tailscale diag panel cover that need and the W-spam
         * was drowning real warnings. */
        /* INFO again (3.0.7-beta.6): the temporary 2026-05-27 WARN filled the
         * 16 KB warning ring in ~100 s and hid the warnings around a Tailnet
         * loss. Raise the SD/console level to INFO to see it. */
        if (loop_start - last_heartbeat_ms > 60000) {
            ESP_LOGI(TAG, "HEARTBEAT: loop=%lu conn=%d rx=%lu tx=%lu stack_free=%lu",
                     (unsigned long)loop_count, ml->derp.connected,
                     (unsigned long)s_derp_frames_rx, (unsigned long)frames_tx,
                     (unsigned long)uxTaskGetStackHighWaterMark(NULL));
            last_heartbeat_ms = loop_start;
        }

        /* ---- Periodic status logging (always, even when disconnected) ---- */
        {
            uint64_t now_ms = loop_start;
            if (now_ms - last_status_ms > 60000) {
                ESP_LOGI(TAG, "DERP status: connected=%d fd=%d rx=%lu tx=%lu loops=%lu",
                         ml->derp.connected, ml->derp.sockfd,
                         (unsigned long)s_derp_frames_rx, (unsigned long)frames_tx,
                         (unsigned long)loop_count);
                last_status_ms = now_ms;
            }
        }

        /* ---- Handle DERP connect request from coord task ---- */
        {
            EventBits_t bits = xEventGroupGetBits(ml->events);
            if ((bits & ML_EVT_DERP_CONNECT_REQ) && !ml->derp.connected) {
                xEventGroupClearBits(ml->events, ML_EVT_DERP_CONNECT_REQ);
                derp_wanted = true;
                /* Retry up to 3 times with 2s backoff */
                for (int attempt = 0; attempt < 3 && !ml->derp.connected; attempt++) {
                    if (attempt > 0) {
                        ESP_LOGW(TAG, "DERP connect retry %d/3 in 2s...", attempt + 1);
                        vTaskDelay(pdMS_TO_TICKS(2000));
                    } else {
                        ESP_LOGI(TAG, "DERP connect requested, connecting from I/O task");
                    }
                    if (ml_derp_connect(ml) == ESP_OK) {
                        connected_since_ms = ml_get_time_ms();
                        verbose_phase = true;
                        break;
                    }
                    ESP_LOGW(TAG, "DERP connect attempt %d failed", attempt + 1);
                }
            }
            if (bits & ML_EVT_DERP_RECONNECT) {
                xEventGroupClearBits(ml->events, ML_EVT_DERP_RECONNECT);
                derp_wanted = true;
                ESP_LOGW(TAG, "DERP reconnect requested (was %s)",
                         ml->derp.connected ? "connected" : "disconnected");
                /* Teardown race safety: ml_derp_disconnect destroys the ssl
                 * context the reader task may be inside. Mark disconnected
                 * first, then busy-wait (<=200ms) for the reader to park
                 * (rx_parked=true => not touching ssl) before destroying it. */
                ml->derp.connected = false;
                for (int i = 0; i < 20 && !ml->derp.rx_parked; i++)
                    vTaskDelay(pdMS_TO_TICKS(10));
                ml_derp_disconnect(ml);
                verbose_phase = false;
                /* Auto-reconnect after disconnect. Backoff softened 2026-05-27
                 * (1s+3×2s ≈ 7s outage → 200ms+3×500ms) so a transient flap
                 * costs sub-second, not multi-second, of dropped relay traffic. */
                vTaskDelay(pdMS_TO_TICKS(200));
                for (int attempt = 0; attempt < 3 && !ml->derp.connected; attempt++) {
                    if (attempt > 0) {
                        ESP_LOGW(TAG, "DERP reconnect retry %d/3 in 500ms...", attempt + 1);
                        vTaskDelay(pdMS_TO_TICKS(500));
                    }
                    if (ml_derp_connect(ml) == ESP_OK) {
                        connected_since_ms = ml_get_time_ms();
                        verbose_phase = true;
                        break;
                    }
                    ESP_LOGW(TAG, "DERP reconnect attempt %d failed", attempt + 1);
                }
            }
        }

        /* Disable verbose logging after 15s */
        if (verbose_phase && ml_get_time_ms() - connected_since_ms > 15000) {
            verbose_phase = false;
        }

        if (!ml->derp.connected) {
            /* #33: nothing external re-arms a failed connect while coord sits
             * in COORD_LONG_POLL — recovery must happen here. Retry forever
             * on exponential backoff (cap matches the coord reconnect
             * policy's never-give-up shape). */
            if (derp_wanted) {
                uint64_t now = ml_get_time_ms();
                if (derp_next_retry_ms == 0) {
                    derp_next_retry_ms = now + derp_backoff_ms;
                } else if (now >= derp_next_retry_ms) {
                    ESP_LOGW(TAG, "DERP down — retrying connect (backoff %lus)",
                             (unsigned long)(derp_backoff_ms / 1000));
                    if (ml_derp_connect(ml) == ESP_OK) {
                        connected_since_ms = ml_get_time_ms();
                        verbose_phase = true;
                    } else {
                        ml->rc_derp_retry++;
                        derp_backoff_ms *= 2;
                        if (derp_backoff_ms > ML_DERP_RETRY_MAX_MS) {
                            derp_backoff_ms = ML_DERP_RETRY_MAX_MS;
                        }
                        derp_next_retry_ms = ml_get_time_ms() + derp_backoff_ms;
                    }
                }
            }
            vTaskDelay(pdMS_TO_TICKS(100));
            continue;
        }

        /* Connected: reset the retry ladder so the next outage starts fresh. */
        derp_backoff_ms = ML_DERP_RETRY_MIN_MS;
        derp_next_retry_ms = 0;

        /* #33: RX-liveness watchdog. last_recv_ms advances on every received
         * frame (server keepalives arrive every ~15-60s), so prolonged
         * silence on a "connected" socket means the relay is gone even
         * though TCP looks alive — same self-fed-liveness class as #32. */
        if (ml->derp.last_recv_ms &&
            loop_start > ml->derp.last_recv_ms &&
            loop_start - ml->derp.last_recv_ms > ML_DERP_STALE_MS) {
            ESP_LOGW(TAG, "DERP RX silent for %lu s — relay presumed dead, reconnecting",
                     (unsigned long)((loop_start - ml->derp.last_recv_ms) / 1000));
            ml->rc_derp_rx_wd++;
            xEventGroupSetBits(ml->events, ML_EVT_DERP_RECONNECT);
            continue;
        }
#if ML_DERP_AUX
        derp_aux_maintain(ml, loop_start);
#endif

        /* ---- Phase 1: Drain TX queue (writer's only I/O work now) ----
         * Batch raised 8->32 (2026-05-27) so a single loop can clear a burst
         * instead of dribbling 8 packets per RX-timeout window. The writer no
         * longer does RX (moved to ml_derp_rx_task), so the first receive now
         * BLOCKS up to 50ms instead of spinning: this paces the loop and still
         * wakes within 50ms to re-check events/connected. Remaining items in
         * the batch use timeout 0 to clear the burst in one pass. */
        {
            int tx_count;
            for (tx_count = 0; tx_count < 32; tx_count++) {
                ml_derp_tx_item_t item;
                /* First item: block up to 50ms so the writer paces itself
                 * (no RX work to fill idle loops anymore) and wakes within
                 * 50ms to re-check events/connected. Rest of the batch:
                 * timeout 0 to clear a burst in one pass. */
                TickType_t wait = (tx_count == 0) ? pdMS_TO_TICKS(50) : 0;
                if (xQueueReceive(ml->derp_tx_queue, &item, wait) != pdTRUE) {
                    break;
                }
                if (!ml->derp.connected) {
                    free(item.data);
                    continue;
                }
                int ret;
                ml_derp_conn_t *c = &ml->derp;
                if (item.frame_type == DERP_FRAME_SEND_PACKET) {
                    ESP_LOGD(TAG, "DERP TX: SendPacket %d bytes, dest=%02x%02x%02x%02x, hdr=%02x",
                             (int)item.len, item.dest_pubkey[0], item.dest_pubkey[1],
                             item.dest_pubkey[2], item.dest_pubkey[3],
                             item.data[0]);
#if ML_DERP_AUX
                    c = derp_conn_for(ml, item.dest_pubkey);
#endif
                    ret = derp_send_packet(c, item.dest_pubkey, item.data, item.len);
                } else {
                    ret = derp_write_frame(c, item.frame_type, item.data, item.len);
                }
                if (ret < 0 && c != &ml->derp) {
                    ESP_LOGW(TAG, "DERP write failed on the relay of region %u", (unsigned)ml->derp_aux_region[derp_aux_slot(ml, c)]);
                    c->connected = false;      /* closed by derp_aux_maintain() */
                } else if (ret < 0) {
                    ESP_LOGW(TAG, "DERP write failed");
                    ml->derp.connected = false;
                    xEventGroupSetBits(ml->events, ML_EVT_DERP_RECONNECT);
                } else {
                    frames_tx++;
                }
                free(item.data);
            }
            /* A full batch means more is queued: rest after 40 ms of it. */
            if (derp_must_rest(tx_count == 32, ml_get_time_ms(), &tx_busy_since)) vTaskDelay(pdMS_TO_TICKS(10));
        }
        /* Writer paces naturally by blocking up to 50ms on the queue above;
         * RX (and its hot-spin pacing) now lives in ml_derp_rx_task. */
    }

    ESP_LOGI(TAG, "DERP I/O task exiting");
    ml_task_exiting(ml);
    vTaskDelete(NULL);
}

/* ============================================================================
 * DERP RX Task (reader) — owns mbedtls_ssl_read exclusively.
 * One reader + one writer on the same ssl context is the documented mbedtls
 * threading model (safe with renegotiation off, which DERP has). The reader
 * never calls connect/disconnect; it parks (rx_parked=true) whenever it is
 * not touching the ssl context so the writer can tear it down safely.
 * ========================================================================== */

void ml_derp_rx_task(void *arg) {
    microlink_t *ml = (microlink_t *)arg;
    uint64_t rx_busy_since = 0;
    bool readable_idle = false;   /* select() said readable, then nothing was read */
    ESP_LOGI(TAG, "DERP RX task started (Core %d)", xPortGetCoreID());
    ml_derp_conn_t *conns[1 + ML_DERP_AUX_N] = { &ml->derp };
#if ML_DERP_AUX
    for (int i = 0; i < ML_DERP_AUX_N; i++) conns[1 + i] = &ml->derp_aux[i];   /* when the writer opened them */
#endif
    while (!(xEventGroupGetBits(ml->events) & ML_EVT_SHUTDOWN_REQUEST)) {
        bool got = false, any = false;
        for (int k = 0; k < 1 + ML_DERP_AUX_N && conns[k]; k++) {
            ml_derp_conn_t *c = conns[k];
            /* Unparked before the check: the writer clears connected first
             * and then waits for parked, so it never closes a session this
             * pass is about to read. */
            c->rx_parked = false;
            if (!c->connected || c->sockfd < 0) {
                c->rx_parked = true;        /* tell the writer it is safe to teardown */
                continue;
            }
            any = true;
            for (int burst = 0; burst < 32; burst++) {
                if (!c->connected) break;   /* re-check before each read, closes the race */
                int ret = poll_derp_read(ml, c);
                if (ret > 0) {
                    s_derp_frames_rx++;
                    c->last_recv_ms = ml_get_time_ms();
                    got = true;
                } else if (ret == 0) {
                    break;                     /* no data right now */
                } else {
                    ESP_LOGW(TAG, "DERP read error: %d%s", ret, k ? " (auxiliary relay)" : "");
                    c->connected = false;
                    if (!k) xEventGroupSetBits(ml->events, ML_EVT_DERP_RECONNECT);
                    break;
                }
            }
            if (k) c->rx_parked = true;     /* an auxiliary relay can be closed between passes */
        }
        if (!any) {
            vTaskDelay(pdMS_TO_TICKS(10));
            continue;
        }
        /* Idle: wait for bytes (bounded). If the socket was reported readable
         * and the next pass still read nothing, sleep a tick instead: a
         * readable socket that yields no frame must never make this
         * data-plane-priority task spin. */
        if (got) readable_idle = false;
        else if (readable_idle) { vTaskDelay(pdMS_TO_TICKS(10)); readable_idle = false; }
        else readable_idle = derp_wait_readable_any(ml, DERP_RX_IDLE_WAIT_US) > 0;
        if (derp_must_rest(got, ml_get_time_ms(), &rx_busy_since)) vTaskDelay(pdMS_TO_TICKS(10));
    }
    ESP_LOGI(TAG, "DERP RX task exiting");
    ml_task_exiting(ml);
    vTaskDelete(NULL);
}

/* ============================================================================
 * DERP Connection Management (called from coord task)
 * ========================================================================== */

static esp_err_t derp_connect_once(microlink_t *ml);
static esp_err_t derp_open(microlink_t *ml, ml_derp_conn_t *c, const char *derp_host, int derp_port,
                           const ml_derp_node_t *derp_node, unsigned region, bool home);
/* A failed connect tries the next node of the home region next time: a
 * region's nodes forward to each other, so peers reach us on any of them.
 * Without this, one unreachable node kept the relay down for good. */
esp_err_t ml_derp_connect(microlink_t *ml) {
    esp_err_t err = derp_connect_once(ml);
    if (err != ESP_OK) ml->derp_node_pick++;
    return err;
}

static esp_err_t derp_connect_once(microlink_t *ml) {
    /* Determine DERP host/port from DERPMap with node failover.
     * Always start from node 0 (the first/preferred node in the DERPMap).
     * Only rotate to a different node after a SUCCESSFUL connection drops,
     * NOT on connection failure (to avoid bouncing between nodes). */
    const char *derp_host = ML_DERP_HOST;
    int derp_port = ML_DERP_PORT;
    bool region_in_map = false;
    const ml_derp_node_t *derp_node = NULL;   /* the DERPMap node we dial, for its TLS settings */

    if (ml->derp_region_count > 0 && ml->derp_home_region > 0) {
        for (int i = 0; i < ml->derp_region_count; i++) {
            if (ml->derp_regions[i].region_id == ml->derp_home_region) {
                /* The first usable node (preferred), or the next ones after
                 * failures (derp_node_pick, see ml_derp_connect). */
                int usable = 0;
                for (int k = 0; k < ml->derp_regions[i].node_count; k++)
                    usable += !ml->derp_regions[i].nodes[k].stun_only && ml->derp_regions[i].nodes[k].hostname[0];
                int skip = usable ? ml->derp_node_pick % usable : 0;
                for (int attempt = 0; attempt < ml->derp_regions[i].node_count; attempt++) {
                    if (!ml->derp_regions[i].nodes[attempt].stun_only &&
                        ml->derp_regions[i].nodes[attempt].hostname[0] && skip-- <= 0) {
                        derp_host = ml->derp_regions[i].nodes[attempt].hostname;
                        derp_node = &ml->derp_regions[i].nodes[attempt];
                        if (ml->derp_regions[i].nodes[attempt].derp_port > 0) {
                            derp_port = ml->derp_regions[i].nodes[attempt].derp_port;
                        }
                        region_in_map = true;
                        break;
                    }
                }
                break;
            }
        }
    }

    /* Home region absent from this tailnet's DERPMap — typical on
     * self-hosted Headscale where only the embedded region (999) exists
     * while our default is a public Tailscale region. Dialing the hardcoded
     * public fallback would connect us to infrastructure none of our peers
     * use, so pick the map's first usable region instead and make it home
     * (peers on such tailnets live in that region too). */
    for (int pass = 0; pass < 2 && !region_in_map && ml->derp_region_count > 0; pass++) {
        for (int i = 0; i < ml->derp_region_count && !region_in_map; i++) {
            if (pass == 0 && ml->derp_regions[i].avoid) continue;
            for (int j = 0; j < ml->derp_regions[i].node_count; j++) {
                if (!ml->derp_regions[i].nodes[j].stun_only &&
                    ml->derp_regions[i].nodes[j].hostname[0]) {
                    derp_host = ml->derp_regions[i].nodes[j].hostname;
                    derp_node = &ml->derp_regions[i].nodes[j];
                    if (ml->derp_regions[i].nodes[j].derp_port > 0) {
                        derp_port = ml->derp_regions[i].nodes[j].derp_port;
                    }
                    /* A warning when the user asked for this region; with the
                     * built-in default (every self-hosted tailnet without
                     * that region) it is the expected outcome. */
                    if (ml->config.preferred_derp_region) {
                        ESP_LOGW(TAG, "Home DERP region %u not in DERPMap — using region %u (%s)",
                                 ml->derp_home_region, ml->derp_regions[i].region_id, derp_host);
                    } else {
                        ESP_LOGI(TAG, "Home DERP region %u%s not in DERPMap — using region %u (%s)",
                                 ml->derp_home_region,
                                 ml->derp_home_region == ML_DERP_REGION ? " (built-in default)" : "",
                                 ml->derp_regions[i].region_id, derp_host);
                    }
                    ml->derp_home_region = ml->derp_regions[i].region_id;
                    /* Peers look the node up in the region it announces: send
                     * the new one with the next Hostinfo instead of waiting
                     * for an endpoint change to carry it. */
                    ml->netinfo_dirty = true;
                    region_in_map = true;
                    break;
                }
            }
        }
    }

    return derp_open(ml, &ml->derp, derp_host, derp_port, derp_node,
                     ml->derp_home_region ? ml->derp_home_region : ML_DERP_REGION, true);
}

/* TCP + TLS + DERP handshake to one relay node on connection c. The home
 * connection (home=true) is announced as preferred and signals
 * ML_EVT_DERP_CONNECTED; an auxiliary one (a peer's home region) is not
 * preferred, as the reference client marks only its home relay. */
static esp_err_t derp_open(microlink_t *ml, ml_derp_conn_t *c, const char *derp_host, int derp_port,
                           const ml_derp_node_t *derp_node, unsigned region, bool home)
{
    int64_t t_derp_start = esp_timer_get_time();

    ESP_LOGI(TAG, "Connecting to DERP %s:%d (region %u%s)", derp_host, derp_port, region,
             home ? "" : ", for peers homed there");

    /* DNS resolve — accept IPv4 or IPv6 (carrier may be IPv6-only) */
    struct addrinfo hints = { .ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM };
    struct addrinfo *res = NULL;
    char port_str[6];
    snprintf(port_str, sizeof(port_str), "%d", derp_port);

    if (ml_getaddrinfo(derp_host, port_str, &hints, &res) != 0 || !res) {
        /* The DERPMap carries the node's address: use it when DNS fails
         * (TLS below still verifies the certificate for the hostname). */
        res = NULL;
        if (!derp_node || !derp_node->ipv4[0]
            || ml_getaddrinfo(derp_node->ipv4, port_str, &hints, &res) != 0 || !res) {
            ESP_LOGE(TAG, "DNS resolve failed for %s", derp_host);
            return ESP_FAIL;
        }
        ESP_LOGW(TAG, "DNS failed for %s: using its DERPMap address", derp_host);
    }

    int64_t t_derp_dns = esp_timer_get_time();
    ESP_LOGI(TAG, "[TIMING] DERP DNS: %lld ms", (t_derp_dns - t_derp_start) / 1000);

    /* TCP connect — use address family from DNS result */
    int sock = ml_socket(res->ai_family, SOCK_STREAM, 0);
    if (sock < 0) {
        ml_freeaddrinfo(res);
        return ESP_FAIL;
    }

    /* Set connect timeout */
    struct timeval tv = { .tv_sec = 10, .tv_usec = 0 };
    ml_setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    ml_setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    /* Keep the DERP socket off the exit-node tunnel (self-origin must use the
     * physical uplink, not the WG default route — see ml_bind_sock_to_upstream). */
    ml_bind_sock_to_upstream(ml, sock);

    if (ml_connect(sock, res->ai_addr, res->ai_addrlen) < 0) {
        ESP_LOGE(TAG, "TCP connect failed: %d", errno);
        ml_close_sock(sock);
        ml_freeaddrinfo(res);
        return ESP_FAIL;
    }
    ml_freeaddrinfo(res);

    int64_t t_derp_tcp = esp_timer_get_time();
    ESP_LOGI(TAG, "[TIMING] DERP TCP connect: %lld ms", (t_derp_tcp - t_derp_dns) / 1000);

    /* TLS setup */
    mbedtls_ssl_init(&c->ssl);
    mbedtls_ssl_config_init(&c->ssl_conf);
#if MBEDTLS_VERSION_MAJOR < 4
    mbedtls_entropy_init(&c->entropy);
    mbedtls_ctr_drbg_init(&c->ctr_drbg);

    mbedtls_ctr_drbg_seed(&c->ctr_drbg, mbedtls_entropy_func,
                           &c->entropy, NULL, 0);

#endif
    mbedtls_ssl_config_defaults(&c->ssl_conf,
                                 MBEDTLS_SSL_IS_CLIENT,
                                 MBEDTLS_SSL_TRANSPORT_STREAM,
                                 MBEDTLS_SSL_PRESET_DEFAULT);
    /* Always authenticate the relay, including with a custom DERP map. */
    const char *tls_name = (derp_node && derp_node->cert_name[0]) ? derp_node->cert_name : derp_host;
    mbedtls_ssl_conf_authmode(&c->ssl_conf, MBEDTLS_SSL_VERIFY_REQUIRED);
    esp_err_t cb = ml_tls_tailnet_attach(&c->ssl_conf);
    if (cb != ESP_OK) {
        ESP_LOGE(TAG, "DERP TLS: CA bundle attach failed (%s)", esp_err_to_name(cb));
        goto fail_tls;
    }
#if MBEDTLS_VERSION_MAJOR < 4
    mbedtls_ssl_conf_rng(&c->ssl_conf, mbedtls_ctr_drbg_random, &c->ctr_drbg);
#endif
    mbedtls_ssl_conf_read_timeout(&c->ssl_conf, DERP_CONNECT_TIMEOUT_MS);

    if (mbedtls_ssl_setup(&c->ssl, &c->ssl_conf) != 0) {
        /* Typically alloc failure — without this check the handshake below
         * dies with SSL_BAD_INPUT_DATA and the real cause stays hidden. */
        ESP_LOGE(TAG, "mbedtls_ssl_setup failed (out of memory?)");
        goto fail_tls;
    }
    if (mbedtls_ssl_set_hostname(&c->ssl, tls_name) != 0) {
        ESP_LOGE(TAG, "DERP TLS: cannot configure certificate hostname");
        goto fail_tls;
    }
    /* Store socket fd BEFORE setting bio.
     * Use custom BIO callbacks that route through ml_read_sock/ml_write_sock,
     * which transparently support both lwIP and AT socket backends.
     * Timeout is handled via SO_RCVTIMEO. */
    c->sockfd = sock;
    mbedtls_ssl_set_bio(&c->ssl, &c->sockfd,
                         ml_derp_bio_send, NULL, ml_derp_bio_recv_timeout);

    /* TLS handshake - socket has 10s SO_RCVTIMEO from connect phase. */
    int ret;
    while ((ret = mbedtls_ssl_handshake(&c->ssl)) != 0) {
        if (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE) {
            continue;
        }
        char err_buf[128];
        mbedtls_strerror(ret, err_buf, sizeof(err_buf));
        /* The CA-bundle verify callback reports an untrusted chain as
         * X509_FATAL_ERROR; a name mismatch or expiry as CERT_VERIFY_FAILED. */
        if (ret == MBEDTLS_ERR_X509_CERT_VERIFY_FAILED || ret == MBEDTLS_ERR_X509_FATAL_ERROR) {
            uint32_t flags = mbedtls_ssl_get_verify_result(&c->ssl);
            char vrfy[160] = "";
            if (flags != 0 && flags != (uint32_t)-1) mbedtls_x509_crt_verify_info(vrfy, sizeof(vrfy), "", flags);
            ESP_LOGE(TAG, "DERP TLS: certificate of %s rejected (expected name %s, %s)%s%s", derp_host, tls_name,
                     ret == MBEDTLS_ERR_X509_FATAL_ERROR ? "not signed by a trusted CA" : err_buf,
                     vrfy[0] ? ": " : "", vrfy);
        } else {
            ESP_LOGE(TAG, "TLS handshake failed: %s", err_buf);
        }
        goto fail_tls;
    }

    int64_t t_derp_tls = esp_timer_get_time();
    ESP_LOGI(TAG, "[TIMING] DERP TLS handshake: %lld ms", (t_derp_tls - t_derp_tcp) / 1000);
    ESP_LOGI(TAG, "TLS connected to DERP");

    /* HTTP Upgrade: GET /derp with Upgrade: DERP header */
    char upgrade_req[256];
    snprintf(upgrade_req, sizeof(upgrade_req),
             "GET /derp HTTP/1.1\r\n"
             "Host: %s\r\n"
             "Connection: Upgrade\r\n"
             "Upgrade: DERP\r\n"
             "\r\n",
             derp_host);

    ret = mbedtls_ssl_write(&c->ssl, (const uint8_t *)upgrade_req, strlen(upgrade_req));
    if (ret < 0) {
        ESP_LOGE(TAG, "Failed to send HTTP upgrade");
        goto fail_tls;
    }

    /* Read HTTP response byte-by-byte until \r\n\r\n to avoid over-reading
     * into the DERP binary frame stream (matching v1 approach) */
    {
        uint8_t resp_buf[512];
        int resp_len = 0;
        bool found_end = false;
        uint64_t http_start = ml_get_time_ms();

        while (resp_len < (int)sizeof(resp_buf) - 1) {
            if (ml_get_time_ms() - http_start > DERP_CONNECT_TIMEOUT_MS) {
                ESP_LOGE(TAG, "HTTP upgrade response timeout");
                goto fail_tls;
            }

            ret = mbedtls_ssl_read(&c->ssl, resp_buf + resp_len, 1);
            if (ret < 0) {
                if (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE ||
                    ret == MBEDTLS_ERR_SSL_TIMEOUT) {
                    vTaskDelay(pdMS_TO_TICKS(10));
                    continue;
                }
                ESP_LOGE(TAG, "HTTP upgrade read failed: -0x%04x", -ret);
                goto fail_tls;
            }
            if (ret == 0) {
                ESP_LOGE(TAG, "Connection closed during HTTP upgrade");
                goto fail_tls;
            }
            resp_len++;

            /* Check for \r\n\r\n */
            if (resp_len >= 4 &&
                resp_buf[resp_len - 4] == '\r' && resp_buf[resp_len - 3] == '\n' &&
                resp_buf[resp_len - 2] == '\r' && resp_buf[resp_len - 1] == '\n') {
                found_end = true;
                break;
            }
        }

        resp_buf[resp_len] = '\0';

        /* The status line, not "101" anywhere in the answer. */
        if (!found_end || strncmp((char *)resp_buf, "HTTP/1.", 7) || resp_buf[8] != ' '
            || atoi((char *)resp_buf + 9) != 101) {
            ESP_LOGE(TAG, "DERP upgrade rejected: %.100s", resp_buf);
            goto fail_tls;
        }
        ESP_LOGI(TAG, "HTTP 101 Switching Protocols received");
    }

    /* Match v1 exactly: O_NONBLOCK + short SO_RCVTIMEO + SO_SNDTIMEO.
     * O_NONBLOCK ensures read()/write() never block indefinitely.
     * SO_RCVTIMEO provides 100ms polling rhythm for reads.
     * SO_SNDTIMEO prevents writes from blocking too long. */
    {
        int flags = ml_fcntl(sock, F_GETFL, 0);
        if (flags >= 0) {
            ml_fcntl(sock, F_SETFL, flags | O_NONBLOCK);
        }
        struct timeval io_tv = { .tv_sec = 0, .tv_usec = 100000 };  /* 100ms */
        ml_setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &io_tv, sizeof(io_tv));
        ml_setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &io_tv, sizeof(io_tv));
        /* TCP_NODELAY — CRITICAL for a relay carrying many ~1.3KB packets.
         * Without it Nagle's algorithm holds partial segments until the prior
         * segment is ACKed, and Nagle×delayed-ACK stalls each packet ~40-200ms
         * → the classic small-packet throughput collapse (~0.1 Mbit). A phone
         * on the SAME DERP+exit-node gets 25 Mbit, and the canonical Tailscale
         * DERP client sets NODELAY — so the bottleneck was purely here. 2026-05-27 */
        int nodelay = 1;
        ml_setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
    }

    /* ========================================================
     * DERP Handshake: ServerKey -> ClientInfo -> ServerInfo
     * ======================================================== */

    /* Step 1: Read ServerKey frame header using reliable read helper */
    uint8_t frame_type;
    uint32_t frame_len;
    esp_err_t err = derp_recv_frame_header(c, &frame_type, &frame_len, DERP_CONNECT_TIMEOUT_MS);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Failed to read ServerKey frame header (err=%d)", err);
        goto fail_tls;
    }

    if (frame_type != DERP_FRAME_SERVER_KEY || frame_len < 40) {
        ESP_LOGE(TAG, "Expected ServerKey frame (0x01), got 0x%02x len=%lu",
                 frame_type, (unsigned long)frame_len);
        goto fail_tls;
    }

    /* Read and verify 8-byte magic */
    uint8_t magic[8];
    static const uint8_t DERP_MAGIC[8] = {0x44, 0x45, 0x52, 0x50, 0xf0, 0x9f, 0x94, 0x91};
    if (derp_tls_read_all(c, magic, 8, DERP_CONNECT_TIMEOUT_MS) < 0) {
        ESP_LOGE(TAG, "Failed to read ServerKey magic");
        goto fail_tls;
    }

    if (memcmp(magic, DERP_MAGIC, 8) != 0) {
        ESP_LOGE(TAG, "Invalid DERP magic: %02x%02x%02x%02x%02x%02x%02x%02x",
                 magic[0], magic[1], magic[2], magic[3],
                 magic[4], magic[5], magic[6], magic[7]);
        goto fail_tls;
    }
    ESP_LOGI(TAG, "DERP magic verified");

    /* Read 32-byte server public key */
    uint8_t derp_server_key[32];
    if (derp_tls_read_all(c, derp_server_key, 32, DERP_CONNECT_TIMEOUT_MS) < 0) {
        ESP_LOGE(TAG, "Failed to read server key");
        goto fail_tls;
    }

    ESP_LOGI(TAG, "DERP server key received (first 8): %02x%02x%02x%02x%02x%02x%02x%02x",
             derp_server_key[0], derp_server_key[1], derp_server_key[2], derp_server_key[3],
             derp_server_key[4], derp_server_key[5], derp_server_key[6], derp_server_key[7]);

    /* Skip remaining bytes if frame_len > 40 */
    if (frame_len > 40) {
        uint8_t skip_buf[64];
        size_t remaining = frame_len - 40;
        while (remaining > 0) {
            size_t chunk = remaining > sizeof(skip_buf) ? sizeof(skip_buf) : remaining;
            if (derp_tls_read_all(c, skip_buf, chunk, DERP_CONNECT_TIMEOUT_MS) < 0) break;
            remaining -= chunk;
        }
    }

    /* Step 2: Send ClientInfo frame (type 0x02)
     * Payload: [our_nodekey(32)][nonce(24)][nacl_box(JSON)] */
    {
        const char *client_info_json = "{\"Version\":2,\"CanAckPings\":true,\"IsProber\":false}";
        size_t json_len = strlen(client_info_json);

        /* Generate random nonce */
        uint8_t nonce[NACL_BOX_NONCEBYTES];
        esp_fill_random(nonce, NACL_BOX_NONCEBYTES);

        /* Encrypt JSON with NaCl box: our WG private key -> DERP server public key */
        size_t ciphertext_len = json_len + NACL_BOX_MACBYTES;
        uint8_t *ciphertext = malloc(ciphertext_len);
        if (!ciphertext) {
            goto fail_tls;
        }

        if (nacl_box(ciphertext,
                     (const uint8_t *)client_info_json, json_len,
                     nonce,
                     derp_server_key,       /* recipient: DERP server */
                     ml->wg_private_key     /* sender: our WG node key */
                     ) != 0) {
            ESP_LOGE(TAG, "NaCl box encrypt failed");
            free(ciphertext);
            goto fail_tls;
        }

        /* Build ClientInfo frame payload: nodekey(32) + nonce(24) + ciphertext */
        size_t ci_payload_len = 32 + NACL_BOX_NONCEBYTES + ciphertext_len;
        uint8_t *ci_payload = malloc(ci_payload_len);
        if (!ci_payload) {
            free(ciphertext);
            goto fail_tls;
        }

        memcpy(ci_payload, ml->wg_public_key, 32);
        memcpy(ci_payload + 32, nonce, NACL_BOX_NONCEBYTES);
        memcpy(ci_payload + 32 + NACL_BOX_NONCEBYTES, ciphertext, ciphertext_len);
        free(ciphertext);

        ESP_LOGI(TAG, "DERP ClientInfo node_key=%02x%02x%02x%02x%02x%02x%02x%02x",
                 ml->wg_public_key[0], ml->wg_public_key[1],
                 ml->wg_public_key[2], ml->wg_public_key[3],
                 ml->wg_public_key[4], ml->wg_public_key[5],
                 ml->wg_public_key[6], ml->wg_public_key[7]);

        /* Send ClientInfo frame */
        if (derp_write_frame(c, DERP_FRAME_CLIENT_INFO, ci_payload, ci_payload_len) < 0) {
            ESP_LOGE(TAG, "Failed to send ClientInfo");
            free(ci_payload);
            goto fail_tls;
        }
        free(ci_payload);

        ESP_LOGI(TAG, "ClientInfo sent");
    }

    /* Step 3: Read ServerInfo frame (type 0x03) */
    {
        uint8_t si_type;
        uint32_t si_len;
        err = derp_recv_frame_header(c, &si_type, &si_len, DERP_CONNECT_TIMEOUT_MS);
        if (err == ESP_OK && si_type == DERP_FRAME_SERVER_INFO && si_len > 0) {
            /* Read and discard ServerInfo payload */
            uint8_t *si_buf = malloc(si_len);
            if (si_buf) {
                derp_tls_read_all(c, si_buf, si_len, DERP_CONNECT_TIMEOUT_MS);
                free(si_buf);
            }
            ESP_LOGI(TAG, "ServerInfo received (discarded)");
        } else if (err != ESP_OK) {
            ESP_LOGW(TAG, "No ServerInfo frame (continuing anyway)");
        }
    }

    /* Send NotePreferred (type 0x07): only the home relay is preferred */
    {
        uint8_t preferred = home ? 0x01 : 0x00;
        derp_write_frame(c, DERP_FRAME_NOTE_PREFERRED, &preferred, 1);
    }

    /* Switch socket to short timeout for data phase.
     * Long timeout was needed for TLS handshake, but polling must be fast.
     * 2026-05-27: 200ms was starving the TX side — this single I/O task drains
     * the TX queue only at the TOP of each loop, then blocks here in ssl_read
     * for up to the timeout. At 200ms that capped TX servicing to ~5 Hz × 8
     * packets = ~40 pps, collapsing exit-node-over-DERP throughput under load.
     * 20ms lets the loop service TX ~10× more often (canonical Tailscale uses
     * concurrent read/write goroutines; this is the single-task approximation). */
    {
        struct timeval tv = { .tv_sec = 0, .tv_usec = 20000 };  /* 20ms */
        ml_setsockopt(c->sockfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        mbedtls_ssl_conf_read_timeout(&c->ssl_conf, 20);
    }

    c->last_recv_ms = ml_get_time_ms();
    c->connected = true;
    if (home) xEventGroupSetBits(ml->events, ML_EVT_DERP_CONNECTED);

    int64_t t_derp_done = esp_timer_get_time();
    ESP_LOGI(TAG, "[TIMING] DERP total: %lld ms (DNS=%lld, TCP=%lld, TLS=%lld, proto=%lld)",
             (t_derp_done - t_derp_start) / 1000,
             (t_derp_dns - t_derp_start) / 1000,
             (t_derp_tcp - t_derp_dns) / 1000,
             (t_derp_tls - t_derp_tcp) / 1000,
             (t_derp_done - t_derp_tls) / 1000);
    ESP_LOGI(TAG, "DERP handshake complete, connected");
    return ESP_OK;

fail_tls:
    /* Every failure after mbedtls init lands here (#33). Closing only the
     * socket used to leak the full TLS state (~17 KB per attempt via
     * mbedtls_ssl_setup) — enough failed retries exhausted the heap and
     * every later handshake died instantly with SSL_BAD_INPUT_DATA, which
     * would have defeated the endless-retry recovery entirely. */
    mbedtls_ssl_free(&c->ssl);
    mbedtls_ssl_config_free(&c->ssl_conf);
#if MBEDTLS_VERSION_MAJOR < 4
    mbedtls_ctr_drbg_free(&c->ctr_drbg);
    mbedtls_entropy_free(&c->entropy);
#endif
    ml_close_sock(sock);
    c->sockfd = -1;
    return ESP_FAIL;
}

/* Close one relay connection (TLS state and socket). The caller made sure
 * the reader is parked on it. */
static void derp_conn_close(ml_derp_conn_t *c)
{
    c->connected = false;
    if (c->sockfd >= 0) {
        mbedtls_ssl_close_notify(&c->ssl);
        mbedtls_ssl_free(&c->ssl);
        mbedtls_ssl_config_free(&c->ssl_conf);
#if MBEDTLS_VERSION_MAJOR < 4
        mbedtls_ctr_drbg_free(&c->ctr_drbg);
        mbedtls_entropy_free(&c->entropy);
#endif
        ml_close_sock(c->sockfd);
        c->sockfd = -1;
    }
}

void ml_derp_disconnect(microlink_t *ml) {
    ml->derp.connected = false;
    xEventGroupClearBits(ml->events, ML_EVT_DERP_CONNECTED);
    derp_conn_close(&ml->derp);
#if ML_DERP_AUX
    /* The auxiliary relays go with the home one (shutdown, reconnect). */
    for (int s = 0; s < ML_DERP_AUX_N; s++) {
        if (ml->derp_aux[s].sockfd < 0) continue;
        ml->derp_aux[s].connected = false;
        for (int i = 0; i < 20 && !ml->derp_aux[s].rx_parked; i++) vTaskDelay(pdMS_TO_TICKS(10));
        derp_conn_close(&ml->derp_aux[s]);
        ml->derp_aux_region[s] = 0;
    }
#endif

    /* Drain TX queue */
    ml_derp_tx_item_t item;
    /* Partial initialization can reach destroy before this queue exists. */
    while (ml->derp_tx_queue && xQueueReceive(ml->derp_tx_queue, &item, 0) == pdTRUE) {
        free(item.data);
    }

    ESP_LOGI(TAG, "DERP disconnected");
}
