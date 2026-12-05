/* ML-KEM-768 for the hybrid (post-quantum) WireGuard handshake.
 *
 * The vendored mlkem-native (crypto/mlkem, portable C, no native backends) is
 * built here as a single translation unit with wg_mlkem_config.h: its large
 * temporaries go to the heap (PSRAM on the ESP32), which still leaves about
 * 3 KB of stack per operation (host -fstack-usage of the deepest chain,
 * Xtensa frames not yet measured). The handshake runs in the lwIP thread or
 * the relay reader, whose stacks have no such margin, so on the ESP32 each
 * operation runs on a worker task created at the first hybrid handshake
 * (nothing exists while the option is off) and the caller waits for it. The
 * work is bounded (no I/O, no retries); the wait is a stack switch, not
 * extra latency.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "wg_kem.h"

#include <string.h>

#define WG_KEM_HEAP_TEMPS 1
#define MLK_CONFIG_FILE "wg_mlkem_config.h"
#include "crypto/mlkem/mlkem_native.c"

#include "wireguard-platform.h"

void wg_kem_random(uint8_t *out, size_t len) { wireguard_random_bytes(out, len); }

#if defined(ESP_PLATFORM)
#include "esp_heap_caps.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "freertos/idf_additions.h"

/* mlkem-native wants 32-byte alignment (MLK_DEFAULT_ALIGN, undefined after the monolithic include). */
#define WG_KEM_ALIGN 32
void *wg_kem_alloc(size_t len) {
    void *p = heap_caps_aligned_alloc(WG_KEM_ALIGN, len, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    return p ? p : heap_caps_aligned_alloc(WG_KEM_ALIGN, len, MALLOC_CAP_8BIT);
}
void wg_kem_free(void *p) { heap_caps_free(p); }
#else
#include <stdlib.h>
#ifdef WG_KEM_HOST_ALLOC
/* Host tests inject allocation failures. */
void *wg_kem_alloc(size_t len);
void wg_kem_free(void *p);
#else
void *wg_kem_alloc(size_t len) { return malloc(len); }   /* 16-byte aligned is enough on the host */
void wg_kem_free(void *p) { free(p); }
#endif
#endif

typedef enum { KEM_KEYPAIR, KEM_KEYPAIR_DERAND, KEM_CHECK, KEM_ENC, KEM_ENC_DERAND, KEM_DEC } kem_op_t;
typedef struct {
    kem_op_t op;
    uint8_t *a, *b;            /* outputs */
    const uint8_t *in, *coins, *key; /* inputs */
    int rc;
} kem_job_t;

static void kem_run(kem_job_t *j) {
    switch (j->op) {
    case KEM_KEYPAIR:        j->rc = wg_mlkem_keypair(j->a, j->b); break;
    case KEM_KEYPAIR_DERAND: j->rc = wg_mlkem_keypair_derand(j->a, j->b, j->coins); break;
    case KEM_CHECK:          j->rc = wg_mlkem_check_pk(j->in); break;
    case KEM_ENC:            j->rc = wg_mlkem_enc(j->a, j->b, j->in); break;
    case KEM_ENC_DERAND:     j->rc = wg_mlkem_enc_derand(j->a, j->b, j->in, j->coins); break;
    case KEM_DEC:            j->rc = wg_mlkem_dec(j->a, j->in, j->key); break;
    default:                 j->rc = -1; break;
    }
}

static uint32_t s_ops, s_max_us;

#if defined(ESP_PLATFORM)
#define WG_KEM_STACK 6144   /* ~3 KB measured on the host + margin; PSRAM */
#define WG_KEM_PRIO  18     /* the lwIP thread's: it waits on this task */

static SemaphoreHandle_t s_lock, s_done;
static portMUX_TYPE s_mux = portMUX_INITIALIZER_UNLOCKED;
static TaskHandle_t s_task;
static kem_job_t *volatile s_job;

static void kem_task(void *arg) {
    (void)arg;
    for (;;) {
        ulTaskNotifyTake(pdTRUE, portMAX_DELAY);
        kem_job_t *j = s_job;
        if (j) kem_run(j);
        xSemaphoreGive(s_done);
    }
}

/* Created once, at the first hybrid handshake; kept (a handshake comes back
 * every two minutes per hybrid peer). */
static bool kem_start(void) {
    if (s_task) return true;
    if (!s_lock) {
        SemaphoreHandle_t lock = xSemaphoreCreateMutex();
        SemaphoreHandle_t done = xSemaphoreCreateBinary();
        bool won = false;
        if (lock && done) {
            taskENTER_CRITICAL(&s_mux);   /* two first callers (lwIP thread, relay reader) */
            if (!s_lock) { s_done = done; s_lock = lock; won = true; }
            taskEXIT_CRITICAL(&s_mux);
        }
        if (!won) {
            if (lock) vSemaphoreDelete(lock);
            if (done) vSemaphoreDelete(done);
            if (!s_lock) return false;
        }
    }
    if (xSemaphoreTake(s_lock, portMAX_DELAY) != pdTRUE) return false;
    if (!s_task && xTaskCreatePinnedToCoreWithCaps(kem_task, "wg_kem", WG_KEM_STACK, NULL, WG_KEM_PRIO, &s_task,
                                                   tskNO_AFFINITY, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT) != pdPASS) {
        if (xTaskCreatePinnedToCore(kem_task, "wg_kem", WG_KEM_STACK, NULL, WG_KEM_PRIO, &s_task,
                                    tskNO_AFFINITY) != pdPASS) s_task = NULL;
    }
    xSemaphoreGive(s_lock);
    return s_task != NULL;
}

static bool kem_call(kem_job_t *j) {
    if (!kem_start()) return false;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    int64_t t0 = esp_timer_get_time();
    s_job = j;
    xTaskNotifyGive(s_task);
    xSemaphoreTake(s_done, portMAX_DELAY);   /* bounded work, always completes */
    s_job = NULL;
    uint32_t us = (uint32_t)(esp_timer_get_time() - t0);
    s_ops++;
    if (us > s_max_us) s_max_us = us;
    xSemaphoreGive(s_lock);
    return j->rc == 0;
}
#else
static bool kem_call(kem_job_t *j) {
    kem_run(j);
    s_ops++;
    return j->rc == 0;
}
#endif

void wg_kem_stats(uint32_t *ops, uint32_t *max_us) {
    if (ops) *ops = s_ops;
    if (max_us) *max_us = s_max_us;
}

bool wg_kem_keypair(uint8_t ek[WG_KEM_EK_LEN], uint8_t dk[WG_KEM_DK_LEN]) {
    kem_job_t j = { .op = KEM_KEYPAIR, .a = ek, .b = dk };
    return kem_call(&j);
}

bool wg_kem_keypair_derand(uint8_t ek[WG_KEM_EK_LEN], uint8_t dk[WG_KEM_DK_LEN], const uint8_t coins[64]) {
    kem_job_t j = { .op = KEM_KEYPAIR_DERAND, .a = ek, .b = dk, .coins = coins };
    return kem_call(&j);
}

bool wg_kem_check_ek(const uint8_t ek[WG_KEM_EK_LEN]) {
    kem_job_t j = { .op = KEM_CHECK, .in = ek };
    return kem_call(&j);
}

bool wg_kem_encaps(uint8_t ct[WG_KEM_CT_LEN], uint8_t ss[WG_KEM_SS_LEN], const uint8_t ek[WG_KEM_EK_LEN]) {
    kem_job_t j = { .op = KEM_ENC, .a = ct, .b = ss, .in = ek };
    return kem_call(&j);
}

bool wg_kem_encaps_derand(uint8_t ct[WG_KEM_CT_LEN], uint8_t ss[WG_KEM_SS_LEN], const uint8_t ek[WG_KEM_EK_LEN],
                          const uint8_t coins[32]) {
    kem_job_t j = { .op = KEM_ENC_DERAND, .a = ct, .b = ss, .in = ek, .coins = coins };
    return kem_call(&j);
}

bool wg_kem_decaps(uint8_t ss[WG_KEM_SS_LEN], const uint8_t ct[WG_KEM_CT_LEN], const uint8_t dk[WG_KEM_DK_LEN]) {
    kem_job_t j = { .op = KEM_DEC, .a = ss, .in = ct, .key = dk };
    return kem_call(&j);
}
