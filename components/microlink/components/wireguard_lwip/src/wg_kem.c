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

#if defined(WG_KEM_XTENSA_KECCAK)
#include "esp_cpu.h"
#include "esp_log.h"
/* crypto/mlkem_xtensa/keccakf1600_xtensa.S */
void wg_keccakf1600_xtensa(uint64_t state[25], const uint64_t rc[24]);

static int8_t s_keccak_asm;                 /* 0 unchecked, 1 assembly, -1 C */
static uint32_t s_keccak_cycles_c, s_keccak_cycles_asm, s_keccak_cycles_asm_int;
static uint64_t s_keccak_bench_int[25];   /* internal RAM, for the placement comparison */
/* Permutations per task (0 worker, 1 background refill), for the per-operation
 * count in the stats; and one-time cycle counts of the other large steps. */
static volatile uint32_t s_keccak_perms[2];
static uint32_t s_bench_gen_matrix, s_bench_ntt, s_bench_invntt;
static int keccak_perm_slot(void);

static uint32_t keccak_xorshift(uint32_t *x) {
    *x ^= *x << 13;
    *x ^= *x >> 17;
    *x ^= *x << 5;
    return *x;
}

/* First use (on the worker): the assembly must equal the C permutation on
 * the zero, all-ones and pseudo-random states; then both are timed once for
 * the diagnostics. */
static __attribute__((noinline)) void keccak_check(void) {
    uint64_t a[25], b[25];
    uint32_t x = 0x9e3779b9u;
    bool ok = true;
    for (int r = 0; r < 6 && ok; r++) {
        for (int i = 0; i < 25; i++) {
            uint64_t v = r == 0 ? 0 : r == 1 ? ~(uint64_t)0
                       : ((uint64_t)keccak_xorshift(&x) << 32) | keccak_xorshift(&x);
            a[i] = b[i] = v;
        }
        mlk_keccakf1600_permute_c(a);
        wg_keccakf1600_xtensa(b, mlk_KeccakF_RoundConstants);
        if (r == 5) {               /* a second permutation of the same state */
            mlk_keccakf1600_permute_c(a);
            wg_keccakf1600_xtensa(b, mlk_KeccakF_RoundConstants);
        }
        ok = memcmp(a, b, sizeof a) == 0;
    }
    /* Fastest of 16 runs each (preemption only adds): C and assembly with the
     * state where the worker keeps it (its stack, PSRAM first), and the
     * assembly with the state in internal RAM. */
    uint32_t best_c = UINT32_MAX, best_asm = UINT32_MAX, best_int = UINT32_MAX;
    memcpy(s_keccak_bench_int, b, sizeof b);
    for (int i = 0; i < 16; i++) {
        uint32_t t0 = esp_cpu_get_cycle_count();
        mlk_keccakf1600_permute_c(a);
        uint32_t t1 = esp_cpu_get_cycle_count();
        wg_keccakf1600_xtensa(b, mlk_KeccakF_RoundConstants);
        uint32_t t2 = esp_cpu_get_cycle_count();
        wg_keccakf1600_xtensa(s_keccak_bench_int, mlk_KeccakF_RoundConstants);
        uint32_t t3 = esp_cpu_get_cycle_count();
        if (t1 - t0 < best_c) best_c = t1 - t0;
        if (t2 - t1 < best_asm) best_asm = t2 - t1;
        if (t3 - t2 < best_int) best_int = t3 - t2;
    }
    s_keccak_cycles_c = best_c;
    s_keccak_cycles_asm = best_asm;
    s_keccak_cycles_asm_int = best_int;
    if (!ok) { s_keccak_asm = -1; ESP_LOGE("wg_kem", "Keccak assembly disagrees with C; using C"); return; }
    s_keccak_asm = 1;
    /* Where the rest of an operation goes: one transposed matrix (as in
     * encapsulation), one forward and one inverse NTT. */
    mlk_polymat *m = wg_kem_alloc(sizeof(mlk_polymat));
    if (m) {
        uint8_t seed[32];   /* MLKEM_SYMBYTES (undefined after the monolithic include) */
        memset(seed, 0x5a, sizeof seed);
        uint32_t t0 = esp_cpu_get_cycle_count();
        wg_mlkem_gen_matrix(m, seed, 1);   /* mlk_ names are undefined after the include */
        uint32_t t1 = esp_cpu_get_cycle_count();
        wg_mlkem_poly_ntt(&m->vec[0].vec[0]);
        uint32_t t2 = esp_cpu_get_cycle_count();
        wg_mlkem_poly_invntt_tomont(&m->vec[0].vec[1]);
        uint32_t t3 = esp_cpu_get_cycle_count();
        s_bench_gen_matrix = t1 - t0;
        s_bench_ntt = t2 - t1;
        s_bench_invntt = t3 - t2;
        wg_kem_free(m);
    }
}

/* mlkem-native FIPS 202 backend entry (wg_mlkem_fips202_xtensa.h): 0 done,
 * -1 = use the C permutation. Only the KEM worker calls it. */
int wg_keccakf1600_native(uint64_t *state) {
    if (!s_keccak_asm) keccak_check();
    s_keccak_perms[keccak_perm_slot()]++;
    if (s_keccak_asm < 0) return -1;
    wg_keccakf1600_xtensa(state, mlk_KeccakF_RoundConstants);
    return 0;
}
#endif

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

static wg_kem_stats_t s_stats;

/* Stats and the spare key pair are shared by the worker, the refill task and
 * readers: a short critical section on the ESP32, nothing on the host. */
#if defined(ESP_PLATFORM)
#include "freertos/FreeRTOS.h"
static portMUX_TYPE s_state_mux = portMUX_INITIALIZER_UNLOCKED;
#define STATE_LOCK()   taskENTER_CRITICAL(&s_state_mux)
#define STATE_UNLOCK() taskEXIT_CRITICAL(&s_state_mux)
#else
#define STATE_LOCK()   ((void)0)
#define STATE_UNLOCK() ((void)0)
#endif

static int kem_stat_slot(kem_op_t op) {
    switch (op) {
    case KEM_KEYPAIR: case KEM_KEYPAIR_DERAND: return WG_KEM_OP_KEYPAIR;
    case KEM_ENC: case KEM_ENC_DERAND:         return WG_KEM_OP_ENCAPS;
    case KEM_DEC:                              return WG_KEM_OP_DECAPS;
    default:                                   return -1;   /* key check: negligible */
    }
}

#if defined(ESP_PLATFORM)
static uint32_t kem_perms(int slot);
#endif

static void kem_note(kem_op_t op, uint32_t us, uint32_t perms) {
    int k = kem_stat_slot(op);
    if (k < 0) return;
    STATE_LOCK();
    s_stats.perms[k] = perms;
    s_stats.count[k]++;
    s_stats.last_us[k] = us;
    if (s_stats.count[k] == 1 || us < s_stats.min_us[k]) s_stats.min_us[k] = us;   /* closest to the compute cost */
    if (us > s_stats.max_us[k]) s_stats.max_us[k] = us;
    s_stats.total_us[k] += us;
    STATE_UNLOCK();
}

static void kem_wipe(void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
}

/* Spare ephemeral key pair for the next initiation, made ahead (on the ESP32
 * by a low-priority task) so that an initiation copies it instead of waiting
 * for key generation. One pair, used once, wiped when taken. States:
 * EMPTY -> FILLING (filler) -> READY -> TAKING (initiator) -> EMPTY. */
enum { SPARE_EMPTY, SPARE_FILLING, SPARE_READY, SPARE_TAKING };
static void mcache_fill(const uint8_t rho[32]);
static uint8_t *s_spare_ek, *s_spare_dk;
static int s_spare_state;

static bool spare_take(uint8_t *ek, uint8_t *dk) {
    bool got = false;
    STATE_LOCK();
    if (s_spare_state == SPARE_READY) { s_spare_state = SPARE_TAKING; got = true; }
    STATE_UNLOCK();
    if (!got) return false;
    memcpy(ek, s_spare_ek, WG_KEM_EK_LEN);
    memcpy(dk, s_spare_dk, WG_KEM_DK_LEN);
    kem_wipe(s_spare_dk, WG_KEM_DK_LEN);
    kem_wipe(s_spare_ek, WG_KEM_EK_LEN);
    STATE_LOCK();
    s_spare_state = SPARE_EMPTY;
    s_stats.spare_used++;
    STATE_UNLOCK();
    return true;
}

/* Make the spare pair if there is none; true when one is ready. */
static bool spare_fill(void) {
    bool go = false, ready;
    STATE_LOCK();
    if (s_spare_state == SPARE_EMPTY) { s_spare_state = SPARE_FILLING; go = true; }
    ready = s_spare_state == SPARE_READY;
    STATE_UNLOCK();
    if (!go) return ready;
    if (!s_spare_ek) s_spare_ek = wg_kem_alloc(WG_KEM_EK_LEN);   /* kept once made */
    if (!s_spare_dk) s_spare_dk = wg_kem_alloc(WG_KEM_DK_LEN);
    bool ok = s_spare_ek && s_spare_dk;
#if defined(ESP_PLATFORM)
    int64_t t0 = esp_timer_get_time();
    uint32_t p0 = kem_perms(1);
#endif
    if (ok) ok = wg_mlkem_keypair(s_spare_ek, s_spare_dk) == 0;
#if defined(ESP_PLATFORM)
    if (ok) kem_note(KEM_KEYPAIR, (uint32_t)(esp_timer_get_time() - t0), kem_perms(1) - p0);
#else
    if (ok) kem_note(KEM_KEYPAIR, 0, 0);
#endif
    if (!ok && s_spare_dk) kem_wipe(s_spare_dk, WG_KEM_DK_LEN);
    STATE_LOCK();
    s_spare_state = ok ? SPARE_READY : SPARE_EMPTY;
    STATE_UNLOCK();
    if (ok) mcache_fill(s_spare_ek + WG_KEM_EK_LEN - 32);   /* ek = t || rho; ready or not, the pair is usable */
    return ok;
}

bool wg_kem_spare_fill(void) { return spare_fill(); }

/* Transposed matrix of the spare key pair's seed (rho), computed in the
 * background after the pair: decapsulation re-encrypts with it, so the
 * initiator's decapsulation skips the matrix sampling (about a third of
 * it). Small and bounded: two entries, a buffer each kept once made. */
#define WG_KEM_MCACHE 2
enum { MC_EMPTY, MC_WRITING, MC_READY, MC_READING };
static struct { uint8_t rho[32]; uint8_t state; uint32_t seq; void *m; } s_mcache[WG_KEM_MCACHE];
static uint32_t s_mcache_seq;

int wg_mlkem_matrix_cached(void *a, const unsigned char *seed, int transposed) {
    if (!transposed) return 0;
    int hit = -1;
    STATE_LOCK();
    for (int i = 0; i < WG_KEM_MCACHE && hit < 0; i++)
        if (s_mcache[i].state == MC_READY && !memcmp(s_mcache[i].rho, seed, 32)) { s_mcache[i].state = MC_READING; hit = i; }
    STATE_UNLOCK();
    if (hit < 0) return 0;
    memcpy(a, s_mcache[hit].m, sizeof(mlk_polymat));
    STATE_LOCK();
    s_mcache[hit].state = MC_EMPTY;      /* one decapsulation per spare pair */
    s_stats.matrix_hits++;
    STATE_UNLOCK();
    return 1;
}

static void mcache_fill(const uint8_t rho[32]) {
    int k = -1;
    STATE_LOCK();
    for (int i = 0; i < WG_KEM_MCACHE && k < 0; i++)
        if (s_mcache[i].state == MC_EMPTY) k = i;
    for (int i = 0; i < WG_KEM_MCACHE; i++)     /* else the oldest unused one */
        if (k < 0 ? s_mcache[i].state == MC_READY
                  : (s_mcache[k].state == MC_READY && s_mcache[i].state == MC_READY && s_mcache[i].seq < s_mcache[k].seq))
            k = i;
    if (k >= 0) s_mcache[k].state = MC_WRITING;
    STATE_UNLOCK();
    if (k < 0) return;
    if (!s_mcache[k].m) s_mcache[k].m = wg_kem_alloc(sizeof(mlk_polymat));
    bool ok = s_mcache[k].m != NULL;
    if (ok) {
        memcpy(s_mcache[k].rho, rho, 32);
        wg_mlkem_gen_matrix((mlk_polymat *)s_mcache[k].m, rho, 1);   /* mlk_gen_matrix */
    }
    STATE_LOCK();
    s_mcache[k].state = ok ? MC_READY : MC_EMPTY;
    s_mcache[k].seq = ++s_mcache_seq;
    STATE_UNLOCK();
}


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

#if defined(ESP_PLATFORM)
#define WG_KEM_STACK 6144   /* ~3 KB measured on the host + margin; PSRAM */
#define WG_KEM_PRIO  18     /* the lwIP thread's: it waits on this task */

static SemaphoreHandle_t s_lock, s_done;
static portMUX_TYPE s_mux = portMUX_INITIALIZER_UNLOCKED;
static TaskHandle_t s_task;
static kem_job_t *volatile s_job;
static TaskHandle_t s_refill;

#define WG_KEM_REFILL_PRIO 2   /* above idle: background work only */

#if defined(WG_KEM_XTENSA_KECCAK)
static int keccak_perm_slot(void) { return xTaskGetCurrentTaskHandle() == s_refill ? 1 : 0; }
static uint32_t kem_perms(int slot) { return s_keccak_perms[slot]; }
#else
static uint32_t kem_perms(int slot) { (void)slot; return 0; }
#endif

static void refill_task(void *arg) {
    (void)arg;
    for (;;) {
        spare_fill();
        ulTaskNotifyTake(pdTRUE, portMAX_DELAY);
    }
}

static void spare_kick(void) {
    if (s_refill) xTaskNotifyGive(s_refill);
}

static void kem_task(void *arg) {
    (void)arg;
#if defined(WG_KEM_XTENSA_KECCAK)
    keccak_check();   /* before the refill task can use Keccak */
#endif
    if (xTaskCreatePinnedToCoreWithCaps(refill_task, "wg_kem_bg", WG_KEM_STACK, NULL, WG_KEM_REFILL_PRIO, &s_refill,
                                        tskNO_AFFINITY, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT) != pdPASS)
        s_refill = NULL;   /* no spare pairs: initiations generate their own */
    for (;;) {
        ulTaskNotifyTake(pdTRUE, portMAX_DELAY);
        kem_job_t *j = s_job;
        if (j) {
            int64_t t0 = esp_timer_get_time();
            uint32_t p0 = kem_perms(0);
            kem_run(j);
            kem_note(j->op, (uint32_t)(esp_timer_get_time() - t0), kem_perms(0) - p0);
        }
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
    s_job = j;
    xTaskNotifyGive(s_task);
    xSemaphoreTake(s_done, portMAX_DELAY);   /* bounded work, always completes */
    s_job = NULL;
    xSemaphoreGive(s_lock);
    return j->rc == 0;
}
#else
static bool kem_start(void) { return true; }
static void spare_kick(void) {}
static bool kem_call(kem_job_t *j) {
    kem_run(j);
    kem_note(j->op, 0, 0);
    return j->rc == 0;
}
#endif

static void kem_stats_extra(wg_kem_stats_t *out) {
#if defined(WG_KEM_XTENSA_KECCAK)
    out->keccak_asm = s_keccak_asm;
    out->keccak_cycles_c = s_keccak_cycles_c;
    out->keccak_cycles_asm = s_keccak_cycles_asm;
    out->keccak_cycles_asm_int = s_keccak_cycles_asm_int;
    out->bench_gen_matrix = s_bench_gen_matrix;
    out->bench_ntt = s_bench_ntt;
    out->bench_invntt = s_bench_invntt;
#else
    out->keccak_asm = 0;
    out->keccak_cycles_c = out->keccak_cycles_asm = out->keccak_cycles_asm_int = 0;
    out->bench_gen_matrix = out->bench_ntt = out->bench_invntt = 0;
#endif
}

void wg_kem_get_stats(wg_kem_stats_t *out) {
    if (!out) return;
    STATE_LOCK();
    *out = s_stats;
    STATE_UNLOCK();
    kem_stats_extra(out);
}

bool wg_kem_keypair(uint8_t ek[WG_KEM_EK_LEN], uint8_t dk[WG_KEM_DK_LEN]) {
    if (!kem_start()) return false;
    bool ok = spare_take(ek, dk);
    if (!ok) {
        kem_job_t j = { .op = KEM_KEYPAIR, .a = ek, .b = dk };
        ok = kem_call(&j);
    }
    spare_kick();   /* the next one, in the background */
    return ok;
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
