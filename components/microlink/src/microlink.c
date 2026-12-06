/**
 * @file microlink.c
 * @brief MicroLink v2 - Public API and Task Orchestration
 *
 * Creates all FreeRTOS tasks, queues, and event groups.
 * Provides the public API that the application calls.
 */

#include "microlink_internal.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "esp_mac.h"
#include "esp_wifi.h"
#include "nvs_flash.h"
#include "nvs.h"
#include "cJSON.h"
#include "esp_tls.h"
#include <string.h>
#include <stdio.h>
#include <fcntl.h>
#include <time.h>
#include "lwip/sockets.h"
#include "wireguard-platform.h"
#include "wireguard.h"
#include "wireguardif.h"

uint16_t ml_ctrl_capver = ML_CTRL_PROTOCOL_VER_BASE;

#ifdef CONFIG_ML_ENABLE_CELLULAR
#include "ml_cellular.h"
#endif

static const char *TAG = "microlink";

/* NVS keys */
#define NVS_NAMESPACE       "microlink"
#define NVS_KEY_MACHINE_PRI "machine_pri"
#define NVS_KEY_MACHINE_PUB "machine_pub"
#define NVS_KEY_WG_PRI      "wg_private"
#define NVS_KEY_WG_PUB      "wg_public"
#define NVS_KEY_DISCO_PRI   "disco_pri"
#define NVS_KEY_DISCO_PUB   "disco_pub"
#define NVS_KEY_REG_MARKER  "reg_marker"  /* ml_reg_auth.h: node key + key hash */
#define NVS_KEY_NK_EXPIRED  "nk_expired"  /* node key expired: renew at the next start */
#define NVS_KEY_NK_OLD      "nk_old"      /* previous node key until the renewal is accepted */
#define NVS_KEY_CTRL_ADDR   "ctrl_addr"   /* last working control host IPv4 (DNS failure fallback) */

/* X25519 from ml_x25519.h */
#include "ml_x25519.h"
#include "ml_policy.h"   /* diag: map peers, own key expiry */
#include "freertos/idf_additions.h"   /* xQueueCreateWithCaps */

/* ============================================================================
 * Key Management (loaded once at init, read-only after)
 * ========================================================================== */

static void generate_keypair(uint8_t *private_key, uint8_t *public_key) {
    esp_fill_random(private_key, 32);
    private_key[0] &= 248;
    private_key[31] &= 127;
    private_key[31] |= 64;
    ml_x25519_base(public_key, private_key, 1);
}

/* One keypair: the private key from NVS (its public key is derived, never
 * trusted from a separate blob), else a new one. Returns true if it was read. */
static bool load_keypair(nvs_handle_t nvs, const char *pri_name, uint8_t pri[32], uint8_t pub[32])
{
    size_t len = 32;
    if (nvs_get_blob(nvs, pri_name, pri, &len) == ESP_OK && len == 32) {
        ml_x25519_base(pub, pri, 1);
        return true;
    }
    generate_keypair(pri, pub);
    return false;
}

static esp_err_t save_keypair(nvs_handle_t nvs, const char *pri_name, const char *pub_name,
                              const uint8_t pri[32], const uint8_t pub[32])
{
    esp_err_t err = nvs_set_blob(nvs, pri_name, pri, 32);
    if (err == ESP_OK) err = nvs_set_blob(nvs, pub_name, pub, 32);
    return err;
}

static esp_err_t load_or_generate_keys(microlink_t *ml) {
    nvs_handle_t nvs;
    esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &nvs);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "NVS open failed (%s): this identity lasts until restart only",
                 esp_err_to_name(err));
        generate_keypair(ml->machine_private_key, ml->machine_public_key);
        generate_keypair(ml->wg_private_key, ml->wg_public_key);
        generate_keypair(ml->disco_private_key, ml->disco_public_key);
        ml->identity_persistent = false;
        return ESP_OK;
    }

    bool loaded = load_keypair(nvs, NVS_KEY_MACHINE_PRI, ml->machine_private_key, ml->machine_public_key);
    loaded &= load_keypair(nvs, NVS_KEY_WG_PRI, ml->wg_private_key, ml->wg_public_key);
    loaded &= load_keypair(nvs, NVS_KEY_DISCO_PRI, ml->disco_private_key, ml->disco_public_key);

    if (!loaded) {
        /* A failed save used to be logged as saved: the next boot then made
         * another identity, i.e. a new device in the tailnet, which a used
         * single-use auth key can no longer register. */
        err = save_keypair(nvs, NVS_KEY_MACHINE_PRI, NVS_KEY_MACHINE_PUB, ml->machine_private_key, ml->machine_public_key);
        if (err == ESP_OK) err = save_keypair(nvs, NVS_KEY_WG_PRI, NVS_KEY_WG_PUB, ml->wg_private_key, ml->wg_public_key);
        if (err == ESP_OK) err = save_keypair(nvs, NVS_KEY_DISCO_PRI, NVS_KEY_DISCO_PUB, ml->disco_private_key, ml->disco_public_key);
        if (err == ESP_OK) err = nvs_commit(nvs);
        if (err == ESP_OK) {
            ESP_LOGI(TAG, "New identity keys saved to NVS");
        } else {
            ESP_LOGE(TAG, "Saving the identity keys failed (%s): a new identity (a new device "
                          "in the tailnet) would be made at the next restart", esp_err_to_name(err));
        }
    } else {
        ESP_LOGI(TAG, "Keys loaded from NVS");
    }
    /* All three keypairs survived = persistent identity. Surfaced to
     * applications via microlink_diag_t so the UI can tell the operator
     * whether the device is registered-but-stale vs genuinely fresh. */
    ml->identity_persistent = loaded;
    nvs_close(nvs);
    return ESP_OK;
}

/* Was this identity accepted with the configured auth key (ml_reg_auth.h)?
 * Read at the first registration, after the NVS auth key override. */
bool ml_identity_registered(microlink_t *ml)
{
    uint8_t want[ML_REG_MARKER_LEN], have[ML_REG_MARKER_LEN];
    size_t len = sizeof have;
    nvs_handle_t nvs;
    if (!ml->identity_persistent || nvs_open(NVS_NAMESPACE, NVS_READONLY, &nvs) != ESP_OK) return false;
    ml_reg_marker(want, ml->wg_public_key, ml->config.auth_key);
    bool same = nvs_get_blob(nvs, NVS_KEY_REG_MARKER, have, &len) == ESP_OK
                && len == sizeof have && !memcmp(have, want, sizeof want);
    nvs_close(nvs);
    return same;
}

typedef struct { char host[64]; uint32_t ip; } ctrl_addr_rec_t;

uint32_t ml_ctrl_addr_load(microlink_t *ml, const char *host)
{
    if (!host || !host[0]) return 0;
    if (ml->ctrl_addr_ip && !strcmp(ml->ctrl_addr_host, host)) return ml->ctrl_addr_ip;
    ctrl_addr_rec_t rec;
    size_t len = sizeof rec;
    nvs_handle_t nvs;
    if (nvs_open(NVS_NAMESPACE, NVS_READONLY, &nvs) != ESP_OK) return 0;
    bool ok = nvs_get_blob(nvs, NVS_KEY_CTRL_ADDR, &rec, &len) == ESP_OK && len == sizeof rec;
    nvs_close(nvs);
    rec.host[sizeof rec.host - 1] = '\0';
    if (!ok || strcmp(rec.host, host) || !rec.ip) return 0;
    strlcpy(ml->ctrl_addr_host, rec.host, sizeof ml->ctrl_addr_host);
    ml->ctrl_addr_ip = rec.ip;
    return rec.ip;
}

void ml_ctrl_addr_save(microlink_t *ml, const char *host, uint32_t ip)
{
    if (!host || !host[0] || !ip || strlen(host) >= sizeof ml->ctrl_addr_host) return;
    if (ml->ctrl_addr_ip == ip && !strcmp(ml->ctrl_addr_host, host)) return;   /* no flash write */
    if (ml_ctrl_addr_load(ml, host) == ip) return;
    strlcpy(ml->ctrl_addr_host, host, sizeof ml->ctrl_addr_host);
    ml->ctrl_addr_ip = ip;
    ctrl_addr_rec_t rec = {{0}, ip};
    strlcpy(rec.host, host, sizeof rec.host);
    nvs_handle_t nvs;
    if (nvs_open(NVS_NAMESPACE, NVS_READWRITE, &nvs) != ESP_OK) return;
    if (nvs_set_blob(nvs, NVS_KEY_CTRL_ADDR, &rec, sizeof rec) == ESP_OK) nvs_commit(nvs);
    nvs_close(nvs);
}

void ml_identity_mark_expired(microlink_t *ml)
{
    nvs_handle_t nvs;
    (void)ml;
    if (nvs_open(NVS_NAMESPACE, NVS_READWRITE, &nvs) != ESP_OK) return;
    if (nvs_set_u8(nvs, NVS_KEY_NK_EXPIRED, 1) != ESP_OK || nvs_commit(nvs) != ESP_OK)
        ESP_LOGW(TAG, "Recording the node key expiry failed");
    nvs_close(nvs);
}

/* At start, before WireGuard uses the key: a node key the control server
 * reported expired is replaced (the machine and DISCO keys stay), and the
 * old one is presented as OldNodeKey so the same device is renewed, as the
 * reference client does (direct.go regen). Needs an auth key: the server
 * asks to authenticate a renewal. A renewal not accepted yet resumes. */
static void ml_identity_renew_if_expired(microlink_t *ml)
{
    nvs_handle_t nvs;
    uint8_t expired = 0;
    size_t len = 32;
    if (!ml->identity_persistent || nvs_open(NVS_NAMESPACE, NVS_READWRITE, &nvs) != ESP_OK) return;
    if (nvs_get_blob(nvs, NVS_KEY_NK_OLD, ml->old_node_key, &len) == ESP_OK && len == 32) {
        ml->renewing = true;   /* a renewal from an earlier start, not accepted yet */
    } else if (nvs_get_u8(nvs, NVS_KEY_NK_EXPIRED, &expired) == ESP_OK && expired
               && ml->config.auth_key && ml->config.auth_key[0]) {
        uint8_t pri[32], pub[32];
        generate_keypair(pri, pub);
        esp_err_t err = nvs_set_blob(nvs, NVS_KEY_NK_OLD, ml->wg_public_key, 32);
        if (err == ESP_OK) err = save_keypair(nvs, NVS_KEY_WG_PRI, NVS_KEY_WG_PUB, pri, pub);
        if (err == ESP_OK) err = nvs_erase_key(nvs, NVS_KEY_NK_EXPIRED);
        if (err == ESP_OK || err == ESP_ERR_NVS_NOT_FOUND) err = nvs_commit(nvs);
        if (err == ESP_OK) {
            memcpy(ml->old_node_key, ml->wg_public_key, 32);
            memcpy(ml->wg_private_key, pri, 32);
            memcpy(ml->wg_public_key, pub, 32);
            ml->renewing = true;
            ESP_LOGW(TAG, "Node key expired: renewing it with the auth key (same device, settings kept)");
        } else {
            ESP_LOGE(TAG, "Renewing the expired node key failed (%s)", esp_err_to_name(err));
        }
        memset(pri, 0, sizeof pri);
    }
    nvs_close(nvs);
}

/* The control server accepted this identity: record it (once per identity
 * and key, so reconnects do not write flash). Never stores the auth key. */
void ml_identity_mark_registered(microlink_t *ml)
{
    uint8_t want[ML_REG_MARKER_LEN], have[ML_REG_MARKER_LEN];
    size_t len = sizeof have;
    nvs_handle_t nvs;
    ml_reg_marker(want, ml->wg_public_key, ml->config.auth_key);
    if (nvs_open(NVS_NAMESPACE, NVS_READWRITE, &nvs) != ESP_OK) return;
    if (nvs_get_blob(nvs, NVS_KEY_REG_MARKER, have, &len) != ESP_OK || len != sizeof have
        || memcmp(have, want, sizeof want)) {
        esp_err_t err = nvs_set_blob(nvs, NVS_KEY_REG_MARKER, want, sizeof want);
        if (err == ESP_OK) err = nvs_commit(nvs);
        if (err != ESP_OK)
            ESP_LOGW(TAG, "Recording the registration failed (%s): the auth key will be "
                          "presented again at the next restart", esp_err_to_name(err));
    }
    if (ml->renewing) {   /* the renewal is done */
        nvs_erase_key(nvs, NVS_KEY_NK_OLD);
        nvs_erase_key(nvs, NVS_KEY_NK_EXPIRED);
        nvs_commit(nvs);
        ml->renewing = false;
    }
    nvs_close(nvs);
}

/* ============================================================================
 * cJSON PSRAM Hooks
 * ========================================================================== */

static void *cjson_psram_malloc(size_t size) {
    return ml_psram_malloc(size);
}

static portMUX_TYPE s_json_lock = portMUX_INITIALIZER_UNLOCKED;
static bool s_json_ready;
void microlink_json_memory_init(void) {
    taskENTER_CRITICAL(&s_json_lock);
    if (!s_json_ready) {
        cJSON_Hooks hooks = {.malloc_fn = cjson_psram_malloc, .free_fn = free};
        cJSON_InitHooks(&hooks);
        s_json_ready = true;
    }
    taskEXIT_CRITICAL(&s_json_lock);
}

/* ============================================================================
 * Factory Reset
 * ========================================================================== */

esp_err_t microlink_factory_reset(void) {
    esp_err_t err;

    /* Erase key namespace */
    nvs_handle_t nvs;
    err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &nvs);
    if (err == ESP_OK) {
        nvs_erase_all(nvs);
        nvs_commit(nvs);
        nvs_close(nvs);
        ESP_LOGI(TAG, "Factory reset: keys erased");
    }

    /* Erase cached peers */
    ml_peer_nvs_init();
    ml_peer_nvs_clear();
    ml_peer_nvs_deinit();

    ESP_LOGI(TAG, "Factory reset complete");
    return ESP_OK;
}

/* ============================================================================
 * Public API
 * ========================================================================== */

microlink_t *microlink_init(const microlink_config_t *config) {
    if (!config || !config->auth_key) {
        ESP_LOGE(TAG, "Invalid config: auth_key required");
        return NULL;
    }

    /* Standalone clients retain the existing allocator; the router calls
     * this once before other services, so retries never reset live hooks. */
    microlink_json_memory_init();

    /* Allocate context from PSRAM */
    microlink_t *ml = ml_psram_calloc(1, sizeof(microlink_t));
    if (!ml) {
        ESP_LOGE(TAG, "Failed to allocate context");
        return NULL;
    }

    /* Copy config */
    ml->config = *config;
    if (ml->config.max_peers == 0) ml->config.max_peers = ML_MAX_PEERS;
    if (ml->config.max_peers > ML_MAX_PEERS) ml->config.max_peers = ML_MAX_PEERS;
    ml->config.enable_derp = true;  /* Always need DERP for relay */
    /* Hybrid handshake: only in an image built with it (never advertise a
     * capability the WireGuard layer cannot honour). */
    ml->config.pq_handshake = ml->config.pq_handshake && WIREGUARD_HYBRID;
    ml_ctrl_capver = ml->config.pq_handshake ? ML_CTRL_PROTOCOL_VER_PQ : ML_CTRL_PROTOCOL_VER_BASE;
    /* Off in a hybrid image: follow mode (see wireguard_hybrid_follow), since
     * the control server keeps announcing 152 once it was ever sent. */
    wireguard_hybrid_accept(WIREGUARD_HYBRID);
    wireguard_hybrid_follow(!ml->config.pq_handshake);

    /* Seed derp_region_default from config so MapRequest.PreferredDERP and
     * the GUI marker have a value before the first MapResponse arrives. */
    ml->derp_region_default = ml->config.preferred_derp_region
                              ? ml->config.preferred_derp_region
                              : ML_DERP_REGION;

    /* Csontikka v0.1.42: honor configured defaults before the first map echo. */
    if (ml->config.preferred_derp_region || !ml->config.netcheck_override_enabled)
        ml->derp_home_region = ml->derp_region_default;
    ml->state = ML_STATE_IDLE;
    ml->register_user_id = -1;        /* "no RegisterResponse yet" */
    ml->register_user_name[0] = '\0';
    ml->coord_sock = -1;
    ml->use_tls    = false;
    ml->coord_tls  = NULL;
    ml->disco_sock4 = -1;
    ml->disco_sock6 = -1;
    ml->stun_sock = -1;
    ml->stun_sock6 = -1;
    ml->derp.sockfd = -1;
#if ML_DERP_AUX
    for (int i = 0; i < ML_DERP_AUX_N; i++) {
        ml->derp_aux[i].sockfd = -1;
        ml->derp_aux[i].rx_parked = true;
    }
#endif

    /* Resolve timing (0 = use defaults from #defines) */
    ml->t_disco_heartbeat_ms = ml->config.disco_heartbeat_ms ? ml->config.disco_heartbeat_ms : ML_DISCO_HEARTBEAT_MS;
    ml->t_stun_interval_ms = ml->config.stun_interval_ms ? ml->config.stun_interval_ms : ML_STUN_RESTUN_INTERVAL_MS;
    ml->t_ctrl_watchdog_ms = ml->config.ctrl_watchdog_ms ? ml->config.ctrl_watchdog_ms : ML_CTRL_WATCHDOG_MS;

    /* Apply Kconfig priority peer if set and app didn't provide one */
    if (ml->config.priority_peer_ip == 0 && strlen(CONFIG_ML_PRIORITY_PEER_IP) > 0) {
        ml->config.priority_peer_ip = microlink_parse_ip(CONFIG_ML_PRIORITY_PEER_IP);
        if (ml->config.priority_peer_ip) {
            ESP_LOGI(TAG, "Priority peer from Kconfig: %s", CONFIG_ML_PRIORITY_PEER_IP);
        }
    }

    /* Load or generate persistent keys */
    if (load_or_generate_keys(ml) != ESP_OK) {
        free(ml);
        return NULL;
    }

    /* Initialize the TAI64N timestamp base used by wireguard-lwip handshake
     * inits. Peers reject any init timestamp <= the one we sent in our
     * previous boot (replay-attack guard in the WireGuard spec). We persist
     * a per-boot counter in NVS so this boot's base + uptime is always
     * strictly greater than the previous boot's max-emitted timestamp.
     * If real wall-clock has synced (SNTP), prefer that. */
    {
        uint64_t base_seconds = 0;
        time_t wallclock = 0;
        time(&wallclock);
        nvs_handle_t h;
        if (nvs_open(NVS_NAMESPACE, NVS_READWRITE, &h) == ESP_OK) {
            uint64_t prev = 0;
            size_t sz = sizeof(prev);
            nvs_get_blob(h, "wg_tai_base", &prev, &sz);
            if (wallclock > 1700000000) {
                /* Synced: real time, but never below what an earlier boot may have emitted. */
                base_seconds = (uint64_t)wallclock > prev ? (uint64_t)wallclock : prev + 1;
            } else {
                base_seconds = prev + 86400ULL; /* +1 day per boot */
            }
            /* Persist on synced boots too. An unsynced boot after a synced one used to start from
             * a counter far below the real-time stamps the peers had already seen, and every
             * handshake we initiated was dropped as a replay until SNTP caught up. */
            if (base_seconds > prev) {
                nvs_set_blob(h, "wg_tai_base", &base_seconds, sizeof(base_seconds));
                nvs_commit(h);
            }
            nvs_close(h);
        } else if (wallclock > 1700000000) {
            base_seconds = (uint64_t)wallclock;
        }
        wireguard_set_tai64n_base_seconds(base_seconds);
        ESP_LOGI(TAG, "TAI64N base seconds set to %llu (wallclock=%lld)",
                 (unsigned long long)base_seconds, (long long)wallclock);
    }

    /* Initialize peer NVS cache */
    ml_peer_nvs_init();

    /* Initialize HTTP config server (loads NVS peer allowlist + settings) */
    ml->config_httpd = ml_config_httpd_init();

    /* Override config with NVS-saved settings (web UI save → restart flow).
     * NVS settings take priority over Kconfig defaults.  Strings are copied
     * into ml->nvs_* buffers so the const char* pointers remain valid. */
    if (ml->config_httpd) {
        const char *nvs_auth = ml_config_get_auth_key(ml->config_httpd);
        if (nvs_auth) {
            strncpy(ml->nvs_auth_key, nvs_auth, sizeof(ml->nvs_auth_key) - 1);
            ml->config.auth_key = ml->nvs_auth_key;
            ESP_LOGI(TAG, "Auth key overridden from NVS (len=%d)", (int)strlen(nvs_auth));
        }
        /* Device name: full name takes priority, then prefix+MAC, then Kconfig */
        const char *nvs_full_name = ml_config_get_device_name_full(ml->config_httpd);
        if (nvs_full_name) {
            /* Full custom hostname (e.g. "sensor-tailscale") */
            strncpy(ml->nvs_device_name, nvs_full_name, sizeof(ml->nvs_device_name) - 1);
            ml->config.device_name = ml->nvs_device_name;
            ESP_LOGI(TAG, "Device name from NVS (full): %s", ml->nvs_device_name);
        } else {
            const char *nvs_prefix = ml_config_get_device_prefix(ml->config_httpd);
            if (nvs_prefix) {
                /* Device name = prefix + MAC suffix (e.g. "sensor-a1b2c3") */
                uint8_t mac[6];
                esp_read_mac(mac, ESP_MAC_WIFI_STA);
                snprintf(ml->nvs_device_name, sizeof(ml->nvs_device_name),
                         "%s-%02x%02x%02x", nvs_prefix, mac[3], mac[4], mac[5]);
                ml->config.device_name = ml->nvs_device_name;
                ESP_LOGI(TAG, "Device name from NVS (prefix): %s", ml->nvs_device_name);
            }
        }

        /* v2 overrides */
        uint8_t nvs_max = ml_config_get_max_peers(ml->config_httpd);
        if (nvs_max > 0 && nvs_max <= ML_MAX_PEERS) {
            ml->config.max_peers = nvs_max;
            ESP_LOGI(TAG, "Max peers overridden from NVS: %d", nvs_max);
        }
        uint16_t nvs_hb = ml_config_get_disco_heartbeat_ms(ml->config_httpd);
        if (nvs_hb > 0 && nvs_hb <= 60000) {
            ml->config.disco_heartbeat_ms = nvs_hb;
            ml->t_disco_heartbeat_ms = nvs_hb;
            ESP_LOGI(TAG, "DISCO heartbeat overridden from NVS: %dms", nvs_hb);
        }
        uint32_t nvs_pip = ml_config_get_priority_peer_ip(ml->config_httpd);
        if (nvs_pip > 0) {
            ml->config.priority_peer_ip = nvs_pip;
            char pip_str[16];
            microlink_ip_to_str(nvs_pip, pip_str);
            ESP_LOGI(TAG, "Priority peer overridden from NVS: %s", pip_str);
        }
        const char *nvs_ctrl = ml_config_get_ctrl_host(ml->config_httpd);
        if (nvs_ctrl) {
            strncpy(ml->ctrl_host, nvs_ctrl, sizeof(ml->ctrl_host) - 1);
            ESP_LOGI(TAG, "Control plane overridden from NVS: %s", ml->ctrl_host);
        }
        ml->debug_flags = ml_config_get_debug_flags(ml->config_httpd);
        if (ml->debug_flags) {
            ESP_LOGI(TAG, "Debug flags from NVS: 0x%02x", ml->debug_flags);
        }
    }

    /* Public-config plumbing for ctrl_host / advertise_routes — these mirror
     * the NVS-override semantics above but apply even when the HTTP config
     * server is disabled (CONFIG_ML_ENABLE_CONFIG_HTTPD=n). They give an
     * embedding host (e.g. an integrating component) a way to drive the
     * coordinator URL and subnet routes directly through microlink_config_t,
     * without having to write to microlink's internal NVS namespace. */
    if (ml->config.ctrl_host && ml->config.ctrl_host[0]) {
        strncpy(ml->ctrl_host, ml->config.ctrl_host, sizeof(ml->ctrl_host) - 1);
        ml->ctrl_host[sizeof(ml->ctrl_host) - 1] = '\0';
        ESP_LOGI(TAG, "Control plane from config: %s", ml->ctrl_host);
    }
    if (ml->config.advertise_routes && ml->config.advertise_routes[0]) {
        strncpy(ml->advertise_routes, ml->config.advertise_routes,
                sizeof(ml->advertise_routes) - 1);
        ml->advertise_routes[sizeof(ml->advertise_routes) - 1] = '\0';
        ESP_LOGI(TAG, "Advertised routes from config: %s", ml->advertise_routes);
    }

    /* Create event group */
    ml->events = xEventGroupCreate();
    if (!ml->events) {
        ESP_LOGE(TAG, "Failed to create event group");
        free(ml);
        return NULL;
    }

    /* After the NVS auth key override, before WireGuard uses the node key. */
    ml_identity_renew_if_expired(ml);

    /* Create queues */
    ml->derp_tx_queue = xQueueCreate(ML_DERP_TX_QUEUE_DEPTH, sizeof(ml_derp_tx_item_t));
    ml->disco_rx_queue = xQueueCreate(ML_DISCO_RX_QUEUE_DEPTH, sizeof(ml_rx_packet_t));
    ml->wg_rx_queue = xQueueCreate(ML_WG_RX_QUEUE_DEPTH, sizeof(ml_rx_packet_t));
    ml->wg_rx_prio_queue = xQueueCreate(ML_WG_RX_PRIO_QUEUE_DEPTH, sizeof(ml_rx_packet_t));
    ml->wg_rx_wake = xSemaphoreCreateBinary();
    ml->stun_rx_queue = xQueueCreate(ML_STUN_RX_QUEUE_DEPTH, sizeof(ml_rx_packet_t));
    ml->coord_cmd_queue = xQueueCreate(ML_COORD_CMD_QUEUE_DEPTH, sizeof(ml_coord_cmd_t));
    /* PSRAM storage: a map of thousands of peers queues one job per peer;
     * only pointers are queued, never from an ISR. Frees internal RAM too. */
    ml->peer_update_queue = xQueueCreateWithCaps(ML_PEER_UPDATE_QUEUE_DEPTH, sizeof(ml_peer_update_t *),
                                                 MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);

    if (!ml->derp_tx_queue || !ml->disco_rx_queue || !ml->wg_rx_queue || !ml->wg_rx_prio_queue || !ml->wg_rx_wake ||
        !ml->stun_rx_queue || !ml->coord_cmd_queue || !ml->peer_update_queue) {
        ESP_LOGE(TAG, "Failed to create queues");
        microlink_destroy(ml);
        return NULL;
    }

    ESP_LOGI(TAG, "MicroLink v2 initialized (max_peers=%d)", ml->config.max_peers);
    return ml;
}

/* Called before task creation and, on failure, retried by net_io alone. */
bool ml_open_direct_udp(microlink_t *ml)
{
    int fd = ml_socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (fd < 0) return false;
    struct sockaddr_in local = {
        .sin_family = AF_INET, .sin_port = htons(51820), .sin_addr.s_addr = INADDR_ANY,
    };
    if (ml_bind(fd, (struct sockaddr *)&local, sizeof local) < 0) {
        local.sin_port = 0;
        if (ml_bind(fd, (struct sockaddr *)&local, sizeof local) < 0) goto failed;
    }
    /* Preserve DSCP EF for direct datagrams and nonblocking receive. */
    int tos = 0xB8;
    setsockopt(fd, IPPROTO_IP, IP_TOS, &tos, sizeof tos);
    int flags = ml_fcntl(fd, F_GETFL, 0);
    if (flags < 0 || ml_fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) goto failed;
    /* AT modem sockets have only the explicitly bound port. */
#ifdef CONFIG_ML_ENABLE_CELLULAR
    if (!ml_at_socket_is_at_fd(fd))
#endif
    {
        socklen_t length = sizeof local;
        if (getsockname(fd, (struct sockaddr *)&local, &length) != 0) goto failed;
    }
    uint16_t port = ntohs(local.sin_port);
    if (!port) goto failed;
    atomic_store_explicit(&ml->disco_local_port, port, memory_order_relaxed);
    atomic_store_explicit(&ml->disco_sock4, fd, memory_order_release);
    ESP_LOGI(TAG, "DISCO/magicsock UDP socket bound to port %u", (unsigned)port);
    return true;

failed:
    ml_close_sock(fd);
    return false;
}

void microlink_set_peer_api_port(microlink_t *ml, uint16_t port)
{
    if (ml) __atomic_store_n(&ml->config.peer_api_port, port, __ATOMIC_RELEASE);
}

esp_err_t microlink_start(microlink_t *ml) {
    if (!ml) return ESP_ERR_INVALID_ARG;
    if (ml->state != ML_STATE_IDLE) {
        ESP_LOGW(TAG, "Already started (state=%d)", ml->state);
        return ESP_ERR_INVALID_STATE;
    }

    ml->state = ML_STATE_WIFI_WAIT;
    xEventGroupClearBits(ml->events, ML_EVT_TASKS_READY | ML_EVT_SHUTDOWN_REQUEST);
    if (!ml->boot_ms[ML_BOOT_START]) {
        uint64_t now = ml_get_time_ms();
        ml->boot_ms[ML_BOOT_START] = now ? (uint32_t)now : 1;
    }

    /* Set WiFi TX power if configured */
    if (ml->config.wifi_tx_power_dbm > 0) {
        int8_t power_quarter_dbm = ml->config.wifi_tx_power_dbm * 4;
        esp_wifi_set_max_tx_power(power_quarter_dbm);
        ESP_LOGI(TAG, "WiFi TX power set to %d dBm", ml->config.wifi_tx_power_dbm);
    }

#ifdef CONFIG_ML_ZERO_COPY_WG
    /* Zero-copy mode: raw lwIP PCB replaces BSD socket for DISCO/WG UDP.
     * WG packets go directly to wireguardif_network_rx() from tcpip_thread.
     * DISCO packets go to SPSC ring buffer, STUN to existing queue. */
    if (ml_zerocopy_init(ml) != ESP_OK) {
        ESP_LOGE(TAG, "Zero-copy init failed, falling back to BSD socket");
        goto bsd_socket_fallback;
    }
    ESP_LOGI(TAG, "Zero-copy WG mode active (high-throughput)");
    goto skip_bsd_socket;

bsd_socket_fallback:
#endif
    /* Create DISCO/magicsock UDP socket (port 51820 = WireGuard standard)
     * This is the single socket for ALL direct UDP traffic: DISCO pings/pongs,
     * CallMeMaybe probes, and WireGuard encrypted data.
     * Matches v1 microlink_disco_init() and tailscale's pconn4. */
    if (!ml_open_direct_udp(ml))
        ESP_LOGW(TAG, "Direct UDP unavailable at startup; retrying from network I/O");
#ifdef CONFIG_ML_ZERO_COPY_WG
skip_bsd_socket:
    ;
#endif

    /* Create tasks */
    BaseType_t ret;

    /* Largest stacks first: enough total free bytes can still leave no
     * 12KB hole if 6/8/10KB stacks are allocated first. The ready barrier
     * prevents the coordinator from allocating TLS data during this phase. */
    ret = xTaskCreatePinnedToCore(ml_coord_task, "ml_coord", ML_TASK_COORD_STACK,
                                   ml, ML_TASK_COORD_PRIO, &ml->coord_task, ML_TASK_COORD_CORE);
    if (ret != pdPASS) {
        ESP_LOGE(TAG, "Failed to create coord task");
        goto start_failed;
    }
    __atomic_add_fetch(&ml->tasks_alive, 1, __ATOMIC_SEQ_CST);

    ret = xTaskCreatePinnedToCore(ml_derp_tx_task, "ml_derp_tx", ML_TASK_DERP_TX_STACK,
                                   ml, ML_TASK_DERP_TX_PRIO, &ml->derp_tx_task, ML_TASK_DERP_TX_CORE);
    if (ret != pdPASS) {
        ESP_LOGE(TAG, "Failed to create derp_tx task");
        goto start_failed;
    }
    __atomic_add_fetch(&ml->tasks_alive, 1, __ATOMIC_SEQ_CST);

    ret = xTaskCreatePinnedToCore(ml_derp_rx_task, "ml_derp_rx", ML_TASK_DERP_TX_STACK,
                                   ml, ML_TASK_DERP_TX_PRIO, &ml->derp_rx_task, ML_TASK_DERP_TX_CORE);
    if (ret != pdPASS) {
        ESP_LOGE(TAG, "Failed to create derp_rx task");
        goto start_failed;
    }
    __atomic_add_fetch(&ml->tasks_alive, 1, __ATOMIC_SEQ_CST);

    ret = xTaskCreatePinnedToCore(ml_wg_mgr_task, "ml_wg_mgr", ML_TASK_WG_MGR_STACK,
                                   ml, ML_TASK_WG_MGR_PRIO, &ml->wg_mgr_task, ML_TASK_WG_MGR_CORE);
    if (ret != pdPASS) {
        ESP_LOGE(TAG, "Failed to create wg_mgr task");
        goto start_failed;
    }
    __atomic_add_fetch(&ml->tasks_alive, 1, __ATOMIC_SEQ_CST);

    ret = xTaskCreatePinnedToCore(ml_net_io_task, "ml_net_io", ML_TASK_NET_IO_STACK,
                                   ml, ML_TASK_NET_IO_PRIO, &ml->net_io_task, ML_TASK_NET_IO_CORE);
    if (ret != pdPASS) {
        ESP_LOGE(TAG, "Failed to create net_io task");
        goto start_failed;
    }
    __atomic_add_fetch(&ml->tasks_alive, 1, __ATOMIC_SEQ_CST);

    /* WiFi is expected to be connected before microlink_start() is called.
     * Signal the event so coord/wg_mgr tasks proceed immediately. */
    xEventGroupSetBits(ml->events, ML_EVT_WIFI_CONNECTED | ML_EVT_TASKS_READY);

    /* Signal coord task to start connecting */
    ml_coord_cmd_t cmd = ML_CMD_CONNECT;
    xQueueSend(ml->coord_cmd_queue, &cmd, 0);

    /* Start HTTP config server (binds port 80, serves config page + REST API) */
    if (ml->config_httpd) {
        ml_config_httpd_start(ml->config_httpd, ml);
    }

    ESP_LOGI(TAG, "All tasks started");
    return ESP_OK;

start_failed:
    /* Roll back partially created workers/sockets before exposing failure.
     * A caller can retry a transient shortage without retaining half a node. */
    microlink_stop(ml);
    return ml->stop_incomplete ? ESP_ERR_INVALID_STATE : ESP_ERR_NO_MEM;
}

esp_err_t microlink_stop(microlink_t *ml) {
    if (!ml) return ESP_ERR_INVALID_ARG;

    ESP_LOGI(TAG, "Stopping...");
    xEventGroupSetBits(ml->events, ML_EVT_SHUTDOWN_REQUEST);

    /* Unblock any task parked in a blocking socket call so it can observe the
     * shutdown bit and self-delete BEFORE microlink_destroy() frees ml below.
     * Without this a derp_tx task mid-TLS-handshake (mbedtls_ssl_read on
     * derp.sockfd) or the coord task in coord_recv stays blocked past the
     * wait, and the free() races the still-running task → use-after-free
     * panic in mbedtls (observed 2026-05-26: ml_derp_tx crash in
     * ssl_parse_record_header on a WiFi-uplink bounce that re-triggered the
     * connect/teardown path). shutdown() — not close() — wakes the recv
     * without invalidating the fd, so each task still closes its own socket
     * in its normal error path and there is no double-close / fd-reuse race. */
    if (ml->derp.sockfd >= 0) shutdown(ml->derp.sockfd, SHUT_RDWR);
    if (ml->coord_sock >= 0)  shutdown(ml->coord_sock,  SHUT_RDWR);
    /* TLS control-plane connection: coord_sock is -1 and the fd lives inside
     * the esp_tls handle — shut that down too so a blocked esp_tls_conn_read
     * in the coord task wakes up the same way the plain path does. The coord
     * task still owns and destroys the TLS handle in its own teardown path. */
    if (ml->coord_tls) {
        int tls_fd = -1;
        if (esp_tls_get_conn_sockfd(ml->coord_tls, &tls_fd) == ESP_OK && tls_fd >= 0)
            shutdown(tls_fd, SHUT_RDWR);
    }
    /* The coord task may be parked in its reconnect backoff (xQueueReceive on
     * coord_cmd_queue, up to a multi-second timeout) rather than in recv. Poke
     * the queue so it returns to the loop top and sees the shutdown bit
     * instead of sleeping the backoff out while we delete the queue. */
    if (ml->coord_cmd_queue) {
        ml_coord_cmd_t stop_cmd = ML_CMD_DISCONNECT;
        xQueueSend(ml->coord_cmd_queue, &stop_cmd, 0);
    }

    /* Wait for tasks to exit (they check ML_EVT_SHUTDOWN_REQUEST).
     * Tasks call vTaskDelete(NULL) to self-delete, so we must NOT call
     * vTaskDelete() on them again — that causes a crash in uxListRemove
     * because the task's list node is already invalid. Wait for them to
     * sign off (ml_task_exiting) -- bounded, but NOT a fixed delay: a
     * coord task still inside poll_map_update() after the old 3 s sleep
     * met microlink_destroy()'s free() and died in the freed instance
     * (PANIC, reference router, three connect requests in a row). The
     * longest legitimate holdout is a blocking DNS lookup or a TLS
     * handshake that shutdown() cannot interrupt, well inside 15 s. */
    {
        const int max_wait_ms = 15000;
        int waited = 0;
        while (__atomic_load_n(&ml->tasks_alive, __ATOMIC_SEQ_CST) > 0 && waited < max_wait_ms) {
            vTaskDelay(pdMS_TO_TICKS(50));
            waited += 50;
        }
        int left = __atomic_load_n(&ml->tasks_alive, __ATOMIC_SEQ_CST);
        if (left > 0) {
            ESP_LOGE(TAG, "%d task(s) still running %d ms after the stop request -- "
                          "the instance will be leaked rather than freed under them", left, waited);
            ml->stop_incomplete = true;
        } else {
            ESP_LOGI(TAG, "All tasks exited (%d ms)", waited);
            /* microlink_destroy() stops again before it frees. If an earlier
             * stop timed out but every task has signed off by now, nothing
             * runs on the instance any more and it can be freed after all. */
            ml->stop_incomplete = false;
        }
    }

    ml->net_io_task = NULL;
    ml->derp_tx_task = NULL;
    ml->derp_rx_task = NULL;
    ml->coord_task = NULL;
    ml->wg_mgr_task = NULL;

    /* Stop HTTP config server */
    if (ml->config_httpd) {
        ml_config_httpd_stop(ml->config_httpd);
    }

    /* Clean up zero-copy PCB if active */
#ifdef CONFIG_ML_ZERO_COPY_WG
    ml_zerocopy_deinit(ml);
#endif

    /* Close sockets */
    if (ml->disco_sock4 >= 0) { ml_close_sock(ml->disco_sock4); ml->disco_sock4 = -1; }
    if (ml->stun_sock >= 0) { ml_close_sock(ml->stun_sock); ml->stun_sock = -1; }
    if (ml->stun_sock6 >= 0) { ml_close_sock(ml->stun_sock6); ml->stun_sock6 = -1; }

    if (ml->stop_incomplete) {
        /* A task still runs on this instance. IDLE would let microlink_start
         * build a second set of tasks on top of it; ERROR keeps it out of
         * service until microlink_destroy's second stop finds it quiescent. */
        ml->state = ML_STATE_ERROR;
        ESP_LOGE(TAG, "Stopped with a task still running: instance out of service");
        return ESP_ERR_TIMEOUT;
    }
    ml->state = ML_STATE_IDLE;
    ESP_LOGI(TAG, "Stopped");
    return ESP_OK;
}

void microlink_destroy(microlink_t *ml) {
    if (!ml) return;

    microlink_stop(ml);
    if (ml->stop_incomplete) {
        /* A task is still executing on this instance. Freeing it now is the
         * use-after-free we are here to avoid; a leaked instance is the
         * lesser evil and is loud in the log. */
        ESP_LOGE(TAG, "Destroy skipped: a task still runs on this instance (leaked on purpose)");
        return;
    }
    /* Only now is everything the tasks owned quiescent. The DERP TLS state
     * and the long-poll accumulators (two PSRAM buffers of
     * ML_JSON_BUFFER_SIZE) were never released here before: every
     * stop/start cycle lost ~650 KB on the reference router. */
    ml_derp_disconnect(ml);
    if (ml->h2_acc) { free(ml->h2_acc); ml->h2_acc = NULL; ml->h2_acc_len = 0; }
    if (ml->lp_acc) { free(ml->lp_acc); ml->lp_acc = NULL; ml->lp_acc_len = 0; }

    /* Deinitialize peer NVS */
    ml_peer_nvs_deinit();

    /* Deinitialize HTTP config server */
    if (ml->config_httpd) {
        ml_config_httpd_deinit(ml->config_httpd);
        ml->config_httpd = NULL;
    }

    /* Whatever is still queued owns heap memory: packets the disco / wg /
     * stun consumers never got to (data), peer updates the wg_mgr never
     * applied (the update itself). Free them before the queues go. The DERP
     * TX queue was drained by ml_derp_disconnect() above. */
    {
        ml_rx_packet_t pkt;
        QueueHandle_t rxq[] = { ml->disco_rx_queue, ml->wg_rx_queue, ml->wg_rx_prio_queue, ml->stun_rx_queue };
        for (size_t i = 0; i < sizeof(rxq) / sizeof(rxq[0]); i++) {
            if (!rxq[i]) continue;
            while (xQueueReceive(rxq[i], &pkt, 0) == pdTRUE) free(pkt.data);
        }
        ml_peer_update_t *upd;
        if (ml->peer_update_queue) {
            while (xQueueReceive(ml->peer_update_queue, &upd, 0) == pdTRUE) free(upd);
        }
    }

    /* Delete queues */
    if (ml->derp_tx_queue) vQueueDelete(ml->derp_tx_queue);
    if (ml->disco_rx_queue) vQueueDelete(ml->disco_rx_queue);
    if (ml->wg_rx_queue) vQueueDelete(ml->wg_rx_queue);
    if (ml->wg_rx_prio_queue) vQueueDelete(ml->wg_rx_prio_queue);
    if (ml->wg_rx_wake) vSemaphoreDelete(ml->wg_rx_wake);
    if (ml->stun_rx_queue) vQueueDelete(ml->stun_rx_queue);
    if (ml->coord_cmd_queue) vQueueDelete(ml->coord_cmd_queue);
    if (ml->peer_update_queue) vQueueDeleteWithCaps(ml->peer_update_queue);

    /* Delete event group */
    if (ml->events) vEventGroupDelete(ml->events);

    /* Clear keys from memory */
    memset(ml->machine_private_key, 0, 32);
    memset(ml->wg_private_key, 0, 32);
    memset(ml->disco_private_key, 0, 32);

    free(ml);
    ESP_LOGI(TAG, "Destroyed");
}

/* ============================================================================
 * State Queries
 * ========================================================================== */

void ml_task_exiting(microlink_t *ml) {
    if (ml) __atomic_sub_fetch(&ml->tasks_alive, 1, __ATOMIC_SEQ_CST);
}

microlink_state_t microlink_get_state(const microlink_t *ml) {
    return ml ? ml->state : ML_STATE_IDLE;
}

bool microlink_is_connected(const microlink_t *ml) {
    return ml && ml->state == ML_STATE_CONNECTED;
}

uint32_t microlink_get_vpn_ip(const microlink_t *ml) {
    return ml ? ml->vpn_ip : 0;
}

int64_t microlink_get_key_expiry(const microlink_t *ml) {
    return ml ? ml->key_expiry_epoch : 0;
}

esp_err_t microlink_logout(microlink_t *ml, uint32_t timeout_ms) {
    if (!ml || !ml->coord_cmd_queue || !ml->events) return ESP_ERR_INVALID_ARG;
    if (!ml->registered_this_boot && !ml_identity_registered(ml)) return ESP_ERR_INVALID_STATE;
    xEventGroupClearBits(ml->events, ML_EVT_LOGOUT_DONE);
    ml->logout_ok = false;
    ml_coord_cmd_t cmd = ML_CMD_LOGOUT;
    if (xQueueSend(ml->coord_cmd_queue, &cmd, pdMS_TO_TICKS(100)) != pdTRUE) return ESP_ERR_TIMEOUT;
    EventBits_t bits = xEventGroupWaitBits(ml->events, ML_EVT_LOGOUT_DONE, pdTRUE, pdFALSE,
                                           pdMS_TO_TICKS(timeout_ms));
    if (!(bits & ML_EVT_LOGOUT_DONE)) return ESP_ERR_TIMEOUT;
    return ml->logout_ok ? ESP_OK : ESP_FAIL;
}

esp_err_t microlink_rebind(microlink_t *ml) {
    if (!ml) return ESP_ERR_INVALID_ARG;
    if (ml->state == ML_STATE_IDLE) return ESP_ERR_INVALID_STATE;

    ESP_LOGI(TAG, "=== Rebind: forcing coord + DERP reconnect ===");
    __atomic_add_fetch(&ml->netcheck_epoch, 1, __ATOMIC_RELEASE);

    /* Signal the coord task to reconnect. Its ML_CMD_FORCE_RECONNECT path
     * (COORD_RECONNECTING) tears down and re-runs the full
     * STUN -> DNS -> TCP -> Noise -> Register -> MapRequest flow, rebuilding
     * its own sockets; peers and WG state are preserved. */
    xEventGroupClearBits(ml->events, ML_EVT_COORD_REGISTERED);
    ml_coord_cmd_t cmd = ML_CMD_FORCE_RECONNECT;
    xQueueSend(ml->coord_cmd_queue, &cmd, pdMS_TO_TICKS(100));

    /* Signal the DERP I/O task to drop its TLS session and reconnect with a
     * fresh handshake (it watches ML_EVT_DERP_RECONNECT directly). */
    xEventGroupClearBits(ml->events, ML_EVT_DERP_CONNECTED);
    xEventGroupSetBits(ml->events, ML_EVT_DERP_RECONNECT);

    return ESP_OK;
}

int microlink_get_peer_count(const microlink_t *ml) {
    return ml ? ml->peer_count : 0;
}

uint64_t microlink_get_last_derp_heartbeat_ms(const microlink_t *ml) {
    return ml ? ml->derp_last_heartbeat_ms : 0;
}

uint64_t microlink_get_ctrl_last_rx_ms(const microlink_t *ml) {
    return ml ? ml->ctrl_last_rx_ms : 0;
}

void microlink_get_task_states(const microlink_t *ml, microlink_task_states_t *out) {
    if (!out) return;
    out->net_io  = (ml && ml->net_io_task)  ? (int)eTaskGetState(ml->net_io_task)  : -1;
    out->derp_tx = (ml && ml->derp_tx_task) ? (int)eTaskGetState(ml->derp_tx_task) : -1;
    out->coord   = (ml && ml->coord_task)   ? (int)eTaskGetState(ml->coord_task)   : -1;
    out->wg_mgr  = (ml && ml->wg_mgr_task)  ? (int)eTaskGetState(ml->wg_mgr_task)  : -1;
}

esp_err_t microlink_get_peer_info(const microlink_t *ml, int index, microlink_peer_info_t *info) {
    if (!ml || !info || index < 0 || index >= ml->peer_count) {
        return ESP_ERR_INVALID_ARG;
    }
    const ml_peer_t *p = &ml->peers[index];
    info->vpn_ip = p->vpn_ip;
    strncpy(info->hostname, p->hostname, sizeof(info->hostname) - 1);
    memcpy(info->public_key, p->public_key, 32);
    /* Report Tailscale netmap liveness rather than the microlink slot-active
     * flag — `p->active` only means "the peer occupies a slot", not that the
     * remote device is currently reachable on the tailnet. */
    info->online = p->online && p->active;
    info->direct_path = p->has_direct_path;
    info->is_exit_node = p->is_exit_node;
    info->derp_region = p->derp_region;
    info->pq_handshake = p->hybrid;
    info->pq_session = p->wg_peer_index >= 0 && ml->wg_netif &&
                       wireguardif_peer_session_hybrid((struct netif *)ml->wg_netif, (u8_t)p->wg_peer_index);
    info->subnet_route_count = p->subnet_route_count;
    if (info->subnet_route_count > MICROLINK_MAX_PEER_ROUTES) {
        info->subnet_route_count = MICROLINK_MAX_PEER_ROUTES;
    }
    for (int r = 0; r < info->subnet_route_count; r++) {
        info->subnet_routes[r] = p->subnet_routes[r];
    }
    return ESP_OK;
}

#if WIREGUARD_HYBRID
#include "wg_kem.h"
static void pq_op(const wg_kem_stats_t *s, int k, microlink_pq_op_t *o) {
    o->count = s->count[k];
    o->last_us = s->last_us[k];
    o->max_us = s->max_us[k];
    o->min_us = s->min_us[k];
    o->perms = s->perms[k];
    o->avg_us = s->count[k] ? (uint32_t)(s->total_us[k] / s->count[k]) : 0;
}
#endif

esp_err_t microlink_get_pq_stats(const microlink_t *ml, microlink_pq_stats_t *out) {
    if (!out) return ESP_ERR_INVALID_ARG;
    memset(out, 0, sizeof(*out));
#if WIREGUARD_HYBRID
    out->enabled = ml && ml->config.pq_handshake;
    wg_kem_stats_t s;
    wg_kem_get_stats(&s);
    pq_op(&s, WG_KEM_OP_KEYPAIR, &out->keypair);
    pq_op(&s, WG_KEM_OP_ENCAPS, &out->encaps);
    pq_op(&s, WG_KEM_OP_DECAPS, &out->decaps);
    out->keccak_asm = s.keccak_asm;
    out->keccak_cycles_c = s.keccak_cycles_c;
    out->keccak_cycles_asm = s.keccak_cycles_asm;
    out->keccak_cycles_asm_int = s.keccak_cycles_asm_int;
    out->bench_gen_matrix = s.bench_gen_matrix;
    out->bench_ntt = s.bench_ntt;
    out->bench_invntt = s.bench_invntt;
    out->spare_used = s.spare_used;
    out->matrix_hits = s.matrix_hits;
    return ESP_OK;
#else
    (void)ml;
    return ESP_ERR_NOT_SUPPORTED;
#endif
}

esp_err_t microlink_get_diag(const microlink_t *ml, microlink_diag_t *out) {
    if (!ml || !out) return ESP_ERR_INVALID_ARG;
    memset(out, 0, sizeof(*out));
    out->state = ml->state;
    out->connected = (ml->state == ML_STATE_CONNECTED);
    out->vpn_ip = ml->vpn_ip;
    out->wan_public_ip = ml->stun_public_ip;
    out->derp_home_region = ml->derp_home_region;
    out->derp_connected = ml->derp.connected;
#if ML_DERP_AUX
    out->derp_aux_region = ml->derp_aux[0].connected ? ml->derp_aux_region[0] : 0;
    out->derp_aux_region2 = ml->derp_aux[1].connected ? ml->derp_aux_region[1] : 0;
    out->derp_aux_opens = ml->derp_aux_opens;
#endif
    out->derp_region_default = ml->derp_region_default;
    out->peer_count = ml->peer_count;
    int online = 0;
    for (int i = 0; i < ml->peer_count; i++) {
        if (ml->peers[i].active && ml->peers[i].online) online++;
    }
    out->peer_online = online;
    if (ml->state == ML_STATE_CONNECTED && ml->connected_at_ms > 0) {
        uint64_t now_ms = ml_get_time_ms();
        if (now_ms > ml->connected_at_ms) {
            out->uptime_sec = (uint32_t)((now_ms - ml->connected_at_ms) / 1000ULL);
        }
    }
    out->register_user_id = ml->register_user_id;
    strlcpy(out->register_user_name, ml->register_user_name,
            sizeof out->register_user_name);
    out->identity_persistent = ml->identity_persistent;
    out->reg_state = ml->reg_state;
    out->tailnet_lock = ml->tailnet_lock;
    {
        char hex[65];
        for (int i = 0; i < 32; i++) snprintf(hex + i * 2, 3, "%02x", ml->wg_public_key[i]);
        snprintf(out->node_key, sizeof out->node_key, "nodekey:%s", hex);
        ml_policy_status_t pst;
        ml_policy_get_status(&pst);
        out->key_expiry = pst.self_expires;
        out->map_peers = pst.peers;
        uint16_t active = 0;
        for (int i = 0; i < ML_MAX_PEERS; i++) active += ml->peers[i].active;
        out->tunnels_active = active;
        out->tunnel_slots = ML_MAX_PEERS;
    }
    out->rc_coord_stream_wd = ml->rc_coord_stream_wd;
    out->rc_coord_transport = ml->rc_coord_transport;
    out->rc_derp_rx_wd      = ml->rc_derp_rx_wd;
    out->rc_derp_retry      = ml->rc_derp_retry;
    {
        const char *loss = ml->ctrl_loss_reason, *retry = ml->ctrl_retry_reason;
        strlcpy(out->ctrl_loss_reason, loss ? loss : "", sizeof out->ctrl_loss_reason);
        strlcpy(out->ctrl_retry_reason, retry ? retry : "", sizeof out->ctrl_retry_reason);
        out->ctrl_loss_count = ml->ctrl_loss_count;
        out->ctrl_loss_code = ml->ctrl_loss_reason ? ml->ctrl_loss_code : -1;
        out->ctrl_retry_failures = ml->ctrl_retry_failures;
        out->ctrl_last_reconnect_ms = ml->ctrl_last_reconnect_ms;
        strlcpy(out->ctrl_reconnect_stages, ml->ctrl_reconnect_stages, sizeof out->ctrl_reconnect_stages);
    }
    /* First 16 hex chars of the WG public key (= 8 bytes). Enough to
     * eyeball-match against `headscale nodes list` output. */
    for (int i = 0; i < 8; i++) {
        snprintf(out->identity_pubkey_prefix + i * 2, 3,
                 "%02x", ml->wg_public_key[i]);
    }
    out->identity_pubkey_prefix[16] = '\0';
    return ESP_OK;
}

const char *microlink_get_derp_region_name(const microlink_t *ml, uint16_t region_id) {
    if (!ml || region_id == 0) return NULL;
    for (int i = 0; i < ml->derp_region_count; i++) {
        if (ml->derp_regions[i].region_id == region_id && ml->derp_regions[i].name[0]) {
            return ml->derp_regions[i].name;
        }
    }
    return NULL;
}

esp_err_t microlink_set_wg_tx_copyfree(microlink_t *ml, bool on) { return ml_wg_set_tx_copyfree(ml, on); }
bool microlink_get_wg_tx_copyfree(const microlink_t *ml) { return ml ? ml->wg_tx_copyfree : false; }

/* Written by the net I/O and DERP tasks; read by the operations API. */
static volatile uint32_t s_wg_rx_queue_drops;
void ml_count_wg_rx_queue_drop(void) { __atomic_fetch_add(&s_wg_rx_queue_drops, 1, __ATOMIC_RELAXED); }
uint32_t microlink_wg_rx_queue_drops(void) { return __atomic_load_n(&s_wg_rx_queue_drops, __ATOMIC_RELAXED); }

int microlink_get_derp_rtts(const microlink_t *ml, microlink_derp_rtt_t *out, int max) {
    if (!ml || !out || max <= 0) return 0;
    int count = 0;
    for (int i = 0; i < ml->derp_region_count && count < max; i++) {
        uint16_t rtt = ml->derp_rtt_ms[i];
        uint16_t rid = ml->derp_regions[i].region_id;
        if (rid == 0) continue;
        out[count].region_id = rid;
        out[count].rtt_ms = rtt;
        count++;
    }
    /* Insertion sort by rtt_ms ascending; zero-RTT (timeout) goes to the end. */
    for (int i = 1; i < count; i++) {
        microlink_derp_rtt_t cur = out[i];
        uint16_t cur_key = cur.rtt_ms ? cur.rtt_ms : 0xFFFF;
        int j = i - 1;
        while (j >= 0) {
            uint16_t prev_key = out[j].rtt_ms ? out[j].rtt_ms : 0xFFFF;
            if (prev_key <= cur_key) break;
            out[j + 1] = out[j];
            j--;
        }
        out[j + 1] = cur;
    }
    return count;
}

/* ============================================================================
 * Send API
 * ========================================================================== */

esp_err_t microlink_send(microlink_t *ml, uint32_t dest_vpn_ip,
                          const uint8_t *data, size_t len) {
    if (!ml || !data || len == 0 || len > 1400) return ESP_ERR_INVALID_ARG;
    if (ml->state != ML_STATE_CONNECTED) return ESP_ERR_INVALID_STATE;

    /* Find peer by VPN IP */
    for (int i = 0; i < ml->peer_count; i++) {
        if (ml->peers[i].vpn_ip == dest_vpn_ip && ml->peers[i].active) {
            /* TODO: Route through WireGuard tunnel */
            /* For now, queue via DERP as fallback */
            return ml_derp_queue_send(ml, ml->peers[i].public_key, data, len);
        }
    }
    return ESP_ERR_NOT_FOUND;
}

/* ============================================================================
 * Callbacks
 * ========================================================================== */

void microlink_set_state_callback(microlink_t *ml, microlink_state_cb_t cb, void *user_data) {
    if (ml) { ml->state_cb = cb; ml->state_cb_data = user_data; }
}

void microlink_set_peer_callback(microlink_t *ml, microlink_peer_cb_t cb, void *user_data) {
    if (ml) { ml->peer_cb = cb; ml->peer_cb_data = user_data; }
}

void microlink_set_data_callback(microlink_t *ml, microlink_data_cb_t cb, void *user_data) {
    if (ml) { ml->data_cb = cb; ml->data_cb_data = user_data; }
}

/* ============================================================================
 * Utilities
 * ========================================================================== */

void microlink_ip_to_str(uint32_t ip, char *buf) {
    snprintf(buf, 16, "%lu.%lu.%lu.%lu",
             (unsigned long)((ip >> 24) & 0xFF),
             (unsigned long)((ip >> 16) & 0xFF),
             (unsigned long)((ip >> 8) & 0xFF),
             (unsigned long)(ip & 0xFF));
}

uint32_t microlink_parse_ip(const char *ip_str) {
    if (!ip_str) return 0;
    unsigned int a, b, c, d;
    if (sscanf(ip_str, "%u.%u.%u.%u", &a, &b, &c, &d) != 4) return 0;
    if (a > 255 || b > 255 || c > 255 || d > 255) return 0;
    return (a << 24) | (b << 16) | (c << 8) | d;
}

const char *microlink_default_device_name(void) {
    static char name[48] = {0};
    if (name[0] == 0) {
        uint8_t mac[6];
        esp_read_mac(mac, ESP_MAC_WIFI_STA);

        /* Use ML_DEVICE_NAME as prefix if configured, otherwise "esp32" */
        const char *prefix = CONFIG_ML_DEVICE_NAME;
        if (!prefix || !prefix[0]) prefix = "esp32";
        snprintf(name, sizeof(name), "%s-%02x%02x%02x", prefix, mac[3], mac[4], mac[5]);
    }
    return name;
}

const char *microlink_imei_device_name(void) {
#ifdef CONFIG_ML_ENABLE_CELLULAR
    static char name[48] = {0};  /* prefix + "-" + 15-digit IMEI + null */
    const char *imei = ml_cellular_get_imei();
    if (imei && imei[0]) {
        const char *prefix = CONFIG_ML_DEVICE_NAME;
        if (!prefix || !prefix[0]) prefix = "esp32";
        snprintf(name, sizeof(name), "%s-%s", prefix, imei);
        return name;
    }
#endif
    return NULL;
}

extern volatile uint32_t wireguard_first_session_ms;   /* wireguard.c */

void microlink_get_boot_marks(const microlink_t *ml, uint32_t out[ML_BOOT_MARKS]) {
    for (int i = 0; i < ML_BOOT_MARKS; i++) out[i] = 0;
    if (!ml) return;
    for (int i = 0; i < ML_BOOT_FIRST_TUNNEL; i++) out[i] = ml->boot_ms[i];
    out[ML_BOOT_FIRST_TUNNEL] = wireguard_first_session_ms;
}

void microlink_get_boot_fetch(const microlink_t *ml, microlink_boot_fetch_t *out) {
    if (!out) return;
    if (ml) *out = ml->boot_fetch; else memset(out, 0, sizeof *out);
}

uint64_t ml_get_time_ms(void) {
    return (uint64_t)(esp_timer_get_time() / 1000ULL);
}

/* ============================================================================
 * MagicDNS — Resolve tailnet hostnames against peer list
 * ========================================================================== */

/* Case-insensitive string compare (limited to len bytes) */
static int strncasecmp_local(const char *a, const char *b, size_t len) {
    for (size_t i = 0; i < len; i++) {
        char ca = a[i], cb = b[i];
        if (ca >= 'A' && ca <= 'Z') ca += 32;
        if (cb >= 'A' && cb <= 'Z') cb += 32;
        if (ca != cb) return ca - cb;
        if (ca == '\0') return 0;
    }
    return 0;
}

uint32_t microlink_resolve(const microlink_t *ml, const char *hostname) {
    if (!ml || !hostname || hostname[0] == '\0') return 0;

    size_t query_len = strlen(hostname);

    for (int i = 0; i < ml->peer_count; i++) {
        const ml_peer_t *p = &ml->peers[i];
        if (!p->active || p->hostname[0] == '\0') continue;

        /* 1. Exact match (case-insensitive) */
        if (strncasecmp_local(p->hostname, hostname, sizeof(p->hostname)) == 0) {
            return p->vpn_ip;
        }

        /* 2. Prefix match: query "npc1" matches peer "npc1.tail12345.ts.net"
         * The query must match up to the first '.' in the peer hostname. */
        const char *dot = strchr(p->hostname, '.');
        if (dot) {
            size_t short_len = (size_t)(dot - p->hostname);
            if (query_len == short_len &&
                strncasecmp_local(p->hostname, hostname, short_len) == 0) {
                return p->vpn_ip;
            }
        }
    }

    return 0;  /* Not found */
}
