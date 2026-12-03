/* Exact Binary Algorithmic Accelerator & History Dumper for Dwarf Fortress 0.47.05
 * (win64 SDL build, SizeOfImage=0x1f22000, TimeDateStamp=0x6011FB69).
 *
 * Environment variables:
 *   DF_ACCEL_ENABLE=0      Control mode: load DLL, verify PE identity, patch nothing.
 *   DF_ACCEL_H1=0|1        Enable H1 global single-pass inverted index (default 1).
 *   DF_ACCEL_H1_VERIFY=0|1 Verify 100% of H1 queries against reference linear scan (default 0).
 *   DF_ACCEL_DUMP=<path>   Dump canonical world.history JSON before exit.
 *   DF_ACCEL_LOG=<path>    Optional log file path (default: df_accel.log in DF dir).
 */
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* PE identity */
#define EXPECTED_IMAGE_SIZE  0x1f22000u
#define EXPECTED_IMAGE_STAMP 0x6011FB69u

/* H1 patch site & continuation */
#define H1_SITE_RVA 0x7bafa2u
#define H1_CONT_RVA 0x7bafffu
#define H1_CAP      1000u
#define MAX_HFID    (16u << 20)

/* Dump hook site (export_world_info prologue: 0x140aefe50..0x140aefe5b = 12 bytes) */
#define DUMP_SITE_RVA 0xaefe50u
#define DUMP_CONT_RVA 0xaefe5cu

/* Verified 0.47.05 win64 RVAs & struct offsets */
#define CUR_YEAR_RVA    0x16b1980u
#define EV_BEG_RVA      0x1d7a048u
#define EV_END_RVA      0x1d7a050u
#define HF_BEG_RVA      0x1d7a0a8u
#define HF_END_RVA      0x1d7a0b0u
#define COL_BEG_RVA     0x1d7a0c0u
#define COL_END_RVA     0x1d7a0c8u
#define ENT_BEG_RVA     0x1c53718u
#define ENT_END_RVA     0x1c53720u
#define WORLD_DATA_RVA  0x1d6cfd0u
#define WDATA_SITES_OFF 0x168u

#define EV_YEAR_OFF     0x08u
#define EV_ID_OFF       0x20u
#define HF_DIED_YR_OFF  0x30u
#define HF_ID_OFF       0xe0u

#define VSLOT_GET_TYPE  0u
#define VSLOT_GET_REL   (0x50u / 8u)
#define VSLOT_IS_REL    (0x88u / 8u)

#define DF_DEALLOC_RVA  0x2020u

typedef struct {
    int32_t *begin;
    int32_t *end;
    int32_t *cap_end;
} DfVecI32;

typedef int32_t (*ev_get_type_fn)(void *ev);
typedef void    (*ev_get_rel_fn)(void *ev, DfVecI32 *out);
typedef uint8_t (*ev_is_rel_fn)(void *ev, int32_t hfid);
typedef void    (*df_dealloc_fn)(void *ptr, size_t count, size_t elem_sz);

static uint8_t *g_base = NULL;
static FILE *g_log = NULL;
static int g_verify = 0;
static char g_dump_path[MAX_PATH * 2];
static int g_dump_done = 0;

/* Globals referenced from inline asm trampolines */
void *h1_cont = NULL;
void *dump_cont = NULL;

/* H1 inverted index state */
typedef struct {
    uint32_t nmatch;
    uint32_t cap;
    void **m;
    uint32_t *idx;
} Bucket;

typedef struct {
    uint32_t idx;
    void *ev;
} OpaqueEv;

#define CHUNK_SHIFT 12u
#define CHUNK_SIZE  (1u << CHUNK_SHIFT)
#define CHUNK_MASK  (CHUNK_SIZE - 1u)

static Bucket **g_chunks = NULL;
static uint32_t g_scanned = 0;
static void *g_last_ev0 = NULL;
static void *g_last_ev_prev = NULL;
static DfVecI32 g_tmp_vec = { NULL, NULL, NULL };

/* Opaque event vtable fallback (in case any subclass differs between getRelatedHistfigIDs and isRelatedToHistfigID) */
#define MAX_OPAQUE_VT 64u
static uintptr_t g_opaque_vtables[MAX_OPAQUE_VT];
static uint32_t g_n_opaque_vt = 0;
static OpaqueEv *g_opaque_evs = NULL;
static uint32_t g_n_opaque = 0;
static uint32_t g_cap_opaque = 0;

/* Telemetry */
static uint64_t g_calls = 0;
static uint64_t g_verified = 0;
static uint64_t g_mismatch = 0;
static uint64_t g_events_indexed = 0;
static uint64_t g_events_ref = 0;
static uint64_t g_resets = 0;

static inline int32_t ev_get_type(void *ev) {
    return ((ev_get_type_fn)((void **)(*(void ***)ev))[VSLOT_GET_TYPE])(ev);
}

static inline void ev_get_rel(void *ev, DfVecI32 *vec) {
    ((ev_get_rel_fn)((void **)(*(void ***)ev))[VSLOT_GET_REL])(ev, vec);
}

static inline uint8_t ev_is_rel(void *ev, int32_t hfid) {
    return ((ev_is_rel_fn)((void **)(*(void ***)ev))[VSLOT_IS_REL])(ev, hfid);
}

static inline Bucket *get_bucket(uint32_t id) {
    uint32_t hi = id >> CHUNK_SHIFT;
    uint32_t lo = id & CHUNK_MASK;
    if (!g_chunks) {
        g_chunks = (Bucket **)calloc(MAX_HFID >> CHUNK_SHIFT, sizeof(Bucket *));
    }
    if (!g_chunks[hi]) {
        g_chunks[hi] = (Bucket *)calloc(CHUNK_SIZE, sizeof(Bucket));
    }
    return &g_chunks[hi][lo];
}

static void reset_index(void) {
    if (g_chunks) {
        uint32_t nchunks = MAX_HFID >> CHUNK_SHIFT;
        for (uint32_t hi = 0; hi < nchunks; hi++) {
            Bucket *c = g_chunks[hi];
            if (!c) continue;
            for (uint32_t lo = 0; lo < CHUNK_SIZE; lo++) {
                if (c[lo].m) {
                    free(c[lo].m);
                    free(c[lo].idx);
                    c[lo].m = NULL;
                    c[lo].idx = NULL;
                }
                c[lo].nmatch = 0;
                c[lo].cap = 0;
            }
        }
    }
    g_n_opaque = 0;
    g_scanned = 0;
    g_last_ev0 = NULL;
    g_last_ev_prev = NULL;
    g_resets++;
}

static int is_opaque_vtable(uintptr_t vt) {
    for (uint32_t i = 0; i < g_n_opaque_vt; i++) {
        if (g_opaque_vtables[i] == vt) return 1;
    }
    return 0;
}

static void mark_opaque_vtable(uintptr_t vt) {
    if (!is_opaque_vtable(vt) && g_n_opaque_vt < MAX_OPAQUE_VT) {
        g_opaque_vtables[g_n_opaque_vt++] = vt;
    }
}

static void append_bucket(uint32_t id, uint32_t ev_idx, void *ev) {
    Bucket *t = get_bucket(id);
    if (t->nmatch >= H1_CAP) return;
    if (t->nmatch == t->cap) {
        uint32_t ncap = t->cap ? t->cap * 2u : 8u;
        if (ncap > H1_CAP) ncap = H1_CAP;
        t->m = (void **)realloc(t->m, ncap * sizeof(void *));
        t->idx = (uint32_t *)realloc(t->idx, ncap * sizeof(uint32_t));
        t->cap = ncap;
    }
    t->m[t->nmatch] = ev;
    t->idx[t->nmatch] = ev_idx;
    t->nmatch++;
}

static void append_opaque(uint32_t ev_idx, void *ev) {
    if (g_n_opaque == g_cap_opaque) {
        g_cap_opaque = g_cap_opaque ? g_cap_opaque * 2u : 64u;
        g_opaque_evs = (OpaqueEv *)realloc(g_opaque_evs, g_cap_opaque * sizeof(OpaqueEv));
    }
    g_opaque_evs[g_n_opaque].idx = ev_idx;
    g_opaque_evs[g_n_opaque].ev = ev;
    g_n_opaque++;
}

static int cmp_i32(const void *a, const void *b) {
    int32_t x = *(const int32_t *)a;
    int32_t y = *(const int32_t *)b;
    return (x > y) - (x < y);
}

/* Extract sorted, deduplicated non-negative histfig IDs from ev using DF's getRelatedHistfigIDs. */
static uint32_t extract_unique_hfids(void *ev, int32_t *stack_buf, uint32_t stack_cap, int32_t **heap_buf) {
    g_tmp_vec.end = g_tmp_vec.begin;
    ev_get_rel(ev, &g_tmp_vec);
    ptrdiff_t raw_n = g_tmp_vec.end - g_tmp_vec.begin;
    if (raw_n <= 0) {
        *heap_buf = NULL;
        return 0;
    }
    uint32_t n = (uint32_t)raw_n;
    int32_t *arr = stack_buf;
    *heap_buf = NULL;
    if (n > stack_cap) {
        arr = (int32_t *)malloc((size_t)n * sizeof(int32_t));
        *heap_buf = arr;
    }
    uint32_t cnt = 0;
    for (uint32_t i = 0; i < n; i++) {
        int32_t id = g_tmp_vec.begin[i];
        if (id >= 0) {
            arr[cnt++] = id;
        }
    }
    if (cnt <= 1) return cnt;
    if (cnt <= 8) {
        /* Small insertion sort + dedup */
        for (uint32_t i = 1; i < cnt; i++) {
            int32_t v = arr[i];
            uint32_t j = i;
            while (j > 0 && arr[j - 1] > v) {
                arr[j] = arr[j - 1];
                j--;
            }
            arr[j] = v;
        }
    } else {
        qsort(arr, cnt, sizeof(int32_t), cmp_i32);
    }
    uint32_t u = 1;
    for (uint32_t i = 1; i < cnt; i++) {
        if (arr[i] != arr[u - 1]) arr[u++] = arr[i];
    }
    return u;
}

static void advance_index(void **b, uint32_t n) {
    int32_t stack_buf[64];
    while (g_scanned < n) {
        void *ev = b[g_scanned];
        g_events_indexed++;
        uintptr_t vt = (uintptr_t)*(void **)ev;
        if (g_n_opaque_vt > 0 && is_opaque_vtable(vt)) {
            append_opaque(g_scanned, ev);
        } else {
            int32_t *heap_buf = NULL;
            uint32_t u = extract_unique_hfids(ev, stack_buf, 64, &heap_buf);
            const int32_t *ids = heap_buf ? heap_buf : stack_buf;
            for (uint32_t j = 0; j < u; j++) {
                uint32_t uid = (uint32_t)ids[j];
                if (uid < MAX_HFID) {
                    append_bucket(uid, g_scanned, ev);
                }
            }
            if (heap_buf) free(heap_buf);
        }
        g_last_ev_prev = ev;
        if (g_scanned == 0) g_last_ev0 = ev;
        g_scanned++;
    }
}

static uint32_t ref_scan(void **out, uint32_t cap, int32_t hfid, void **b, void **e) {
    uint32_t k = 0;
    for (void **p = b; p < e && k < cap; p++) {
        g_events_ref++;
        if (ev_is_rel(*p, hfid)) {
            out[k++] = *p;
        }
    }
    return k;
}

uint32_t h1_scan(void **out_base, int32_t hfid, uint32_t r9_start) {
    void **b = *(void ***)(g_base + EV_BEG_RVA);
    void **e = *(void ***)(g_base + EV_END_RVA);
    g_calls++;
    if (e <= b || r9_start >= H1_CAP) return 0;

    uint32_t rem = H1_CAP - r9_start;
    void **out = out_base + r9_start;
    uint32_t n = (uint32_t)(e - b);

    if (hfid < 0 || (uint32_t)hfid >= MAX_HFID) {
        return ref_scan(out, rem, hfid, b, e);
    }

    if (g_scanned > n || (g_scanned > 0 && (b[0] != g_last_ev0 || b[g_scanned - 1] != g_last_ev_prev))) {
        reset_index();
    }

    if (g_scanned < n) {
        advance_index(b, n);
    }

    Bucket *t = get_bucket((uint32_t)hfid);
    uint32_t k = 0;
    if (g_n_opaque == 0) {
        k = t->nmatch < rem ? t->nmatch : rem;
        if (k > 0) memcpy(out, t->m, k * sizeof(void *));
    } else {
        uint32_t bi = 0, oi = 0;
        while (k < rem && (bi < t->nmatch || oi < g_n_opaque)) {
            if (bi < t->nmatch && (oi >= g_n_opaque || t->idx[bi] < g_opaque_evs[oi].idx)) {
                out[k++] = t->m[bi++];
            } else {
                void *oev = g_opaque_evs[oi].ev;
                oi++;
                if (ev_is_rel(oev, hfid)) {
                    out[k++] = oev;
                }
            }
        }
    }

    if (g_verify) {
        void *tmp[H1_CAP];
        g_verified++;
        uint32_t kr = ref_scan(tmp, rem, hfid, b, e);
        if (kr != k || memcmp(tmp, out, k * sizeof(void *)) != 0) {
            g_mismatch++;
            if (g_log) {
                fprintf(g_log, "MISMATCH call=%llu hfid=%d r9=%u got=%u ref=%u\n",
                        (unsigned long long)g_calls, (int)hfid, r9_start, k, kr);
                /* Identify the exact offending event vtable(s) */
                for (uint32_t i = 0; i < n; i++) {
                    void *ev = b[i];
                    uint8_t rel = ev_is_rel(ev, hfid);
                    int32_t sb[64];
                    int32_t *hb = NULL;
                    uint32_t u = extract_unique_hfids(ev, sb, 64, &hb);
                    const int32_t *ids = hb ? hb : sb;
                    int found = 0;
                    for (uint32_t j = 0; j < u; j++) {
                        if (ids[j] == hfid) { found = 1; break; }
                    }
                    if (hb) free(hb);
                    if ((rel != 0) != found) {
                        uintptr_t vt = (uintptr_t)*(void **)ev;
                        fprintf(g_log, "  ev_idx=%u type=%d vt_rva=0x%llx is_rel=%u in_get_rel=%d\n",
                                i, (int)ev_get_type(ev), (unsigned long long)(vt - (uintptr_t)g_base),
                                (unsigned)rel, found);
                        mark_opaque_vtable(vt);
                    }
                }
                fflush(g_log);
            }
            if (kr > 0) memcpy(out, tmp, kr * sizeof(void *));
            k = kr;
            reset_index();
        }
    }

    if (g_log && (g_calls % 50000) == 0) {
        fprintf(g_log, "calls=%llu verified=%llu mismatch=%llu indexed=%llu ref_examined=%llu resets=%llu opaque_vt=%u\n",
                (unsigned long long)g_calls, (unsigned long long)g_verified, (unsigned long long)g_mismatch,
                (unsigned long long)g_events_indexed, (unsigned long long)g_events_ref,
                (unsigned long long)g_resets, g_n_opaque_vt);
        fflush(g_log);
    }

    return k;
}

__asm__(
    ".text\n"
    ".globl h1_tramp\n"
    "h1_tramp:\n"
    "  mov 0x78(%rsp), %rax\n"
    "  mov 0xe0(%rax), %edx\n"
    "  lea 0x1780(%rbp), %rcx\n"
    "  mov %r9d, %r8d\n"
    "  sub $0x20, %rsp\n"
    "  call h1_scan\n"
    "  add $0x20, %rsp\n"
    "  add %eax, 0x70(%rsp)\n"
    "  jmp *h1_cont(%rip)\n");
extern void h1_tramp(void);

/* -------------------- Minimal FIPS 180-4 SHA-256 -------------------- */
typedef struct {
    uint32_t s[8];
    uint64_t bitlen;
    uint8_t buf[64];
    size_t buflen;
} Sha256;

static inline uint32_t rotr32(uint32_t x, uint32_t n) { return (x >> n) | (x << (32u - n)); }

static void sha256_transform(Sha256 *c, const uint8_t *blk) {
    static const uint32_t K[64] = {
        0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
        0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
        0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
        0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
        0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
        0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
        0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
        0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
    };
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)blk[i*4] << 24) | ((uint32_t)blk[i*4+1] << 16) |
               ((uint32_t)blk[i*4+2] << 8) | (uint32_t)blk[i*4+3];
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i-15], 7) ^ rotr32(w[i-15], 18) ^ (w[i-15] >> 3);
        uint32_t s1 = rotr32(w[i-2], 17) ^ rotr32(w[i-2], 19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a=c->s[0], b=c->s[1], d0=c->s[2], d=c->s[3], e=c->s[4], f=c->s[5], g=c->s[6], h=c->s[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + K[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & d0) ^ (b & d0);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1; d = d0; d0 = b; b = a; a = t1 + t2;
    }
    c->s[0]+=a; c->s[1]+=b; c->s[2]+=d0; c->s[3]+=d; c->s[4]+=e; c->s[5]+=f; c->s[6]+=g; c->s[7]+=h;
}

static void sha256_init(Sha256 *c) {
    c->s[0]=0x6a09e667u; c->s[1]=0xbb67ae85u; c->s[2]=0x3c6ef372u; c->s[3]=0xa54ff53au;
    c->s[4]=0x510e527fu; c->s[5]=0x9b05688cu; c->s[6]=0x1f83d9abu; c->s[7]=0x5be0cd19u;
    c->bitlen = 0;
    c->buflen = 0;
}

static void sha256_update(Sha256 *c, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    c->bitlen += (uint64_t)len * 8u;
    while (len > 0) {
        size_t take = 64u - c->buflen;
        if (take > len) take = len;
        memcpy(c->buf + c->buflen, p, take);
        c->buflen += take;
        p += take;
        len -= take;
        if (c->buflen == 64u) {
            sha256_transform(c, c->buf);
            c->buflen = 0;
        }
    }
}

static void sha256_final_hex(Sha256 *c, char out[65]) {
    size_t i = c->buflen;
    c->buf[i++] = 0x80;
    if (i > 56u) {
        while (i < 64u) c->buf[i++] = 0;
        sha256_transform(c, c->buf);
        i = 0;
    }
    while (i < 56u) c->buf[i++] = 0;
    for (int k = 0; k < 8; k++) {
        c->buf[56 + k] = (uint8_t)((c->bitlen >> ((7 - k) * 8)) & 0xffu);
    }
    sha256_transform(c, c->buf);
    static const char hex[] = "0123456789abcdef";
    for (int j = 0; j < 8; j++) {
        uint32_t v = c->s[j];
        for (int b = 3; b >= 0; b--) {
            uint8_t byte = (uint8_t)((v >> (b * 8)) & 0xffu);
            out[(j * 4 + (3 - b)) * 2] = hex[byte >> 4];
            out[(j * 4 + (3 - b)) * 2 + 1] = hex[byte & 0xfu];
        }
    }
    out[64] = '\0';
}

/* -------------------- In-Memory History & Legends Dumper -------------------- */
typedef struct {
    int32_t key;
    uint64_t val;
    uint8_t used;
} I32MapEntry;

typedef struct {
    I32MapEntry *entries;
    size_t cap;
    size_t len;
} I32Map;

static void i32map_init(I32Map *m, size_t init_cap) {
    m->cap = init_cap;
    m->len = 0;
    m->entries = (I32MapEntry *)calloc(init_cap, sizeof(I32MapEntry));
}

static void i32map_grow(I32Map *m);

static void i32map_inc(I32Map *m, int32_t key, uint64_t delta) {
    if ((m->len + 1) * 2 >= m->cap) i32map_grow(m);
    size_t mask = m->cap - 1u;
    size_t idx = ((uint32_t)key * 2654435761u) & mask;
    while (m->entries[idx].used) {
        if (m->entries[idx].key == key) {
            m->entries[idx].val += delta;
            return;
        }
        idx = (idx + 1u) & mask;
    }
    m->entries[idx].used = 1;
    m->entries[idx].key = key;
    m->entries[idx].val = delta;
    m->len++;
}

static uint64_t i32map_get(const I32Map *m, int32_t key) {
    size_t mask = m->cap - 1u;
    size_t idx = ((uint32_t)key * 2654435761u) & mask;
    while (m->entries[idx].used) {
        if (m->entries[idx].key == key) return m->entries[idx].val;
        idx = (idx + 1u) & mask;
    }
    return 0;
}

static void i32map_grow(I32Map *m) {
    size_t old_cap = m->cap;
    I32MapEntry *old = m->entries;
    m->cap = old_cap * 2u;
    m->len = 0;
    m->entries = (I32MapEntry *)calloc(m->cap, sizeof(I32MapEntry));
    for (size_t i = 0; i < old_cap; i++) {
        if (old[i].used) i32map_inc(m, old[i].key, old[i].val);
    }
    free(old);
}

static int cmp_map_entry(const void *a, const void *b) {
    const I32MapEntry *x = (const I32MapEntry *)a;
    const I32MapEntry *y = (const I32MapEntry *)b;
    return (x->key > y->key) - (x->key < y->key);
}

static int cmp_u32(const void *a, const void *b) {
    uint32_t x = *(const uint32_t *)a;
    uint32_t y = *(const uint32_t *)b;
    return (x > y) - (x < y);
}

void df_dump_world(void) {
    if (g_dump_done || !g_dump_path[0] || !g_base) return;
    g_dump_done = 1;

    int32_t cur_year = *(int32_t *)(g_base + CUR_YEAR_RVA);
    void **ev_b  = *(void ***)(g_base + EV_BEG_RVA);
    void **ev_e  = *(void ***)(g_base + EV_END_RVA);
    void **hf_b  = *(void ***)(g_base + HF_BEG_RVA);
    void **hf_e  = *(void ***)(g_base + HF_END_RVA);
    void **col_b = *(void ***)(g_base + COL_BEG_RVA);
    void **col_e = *(void ***)(g_base + COL_END_RVA);
    void **ent_b = *(void ***)(g_base + ENT_BEG_RVA);
    void **ent_e = *(void ***)(g_base + ENT_END_RVA);
    uint8_t *wdata = *(uint8_t **)(g_base + WORLD_DATA_RVA);
    void **site_b = wdata ? *(void ***)(wdata + WDATA_SITES_OFF) : NULL;
    void **site_e = wdata ? *(void ***)(wdata + WDATA_SITES_OFF + 8) : NULL;

    size_t total_events = (ev_e > ev_b) ? (size_t)(ev_e - ev_b) : 0;
    size_t total_histfigs = (hf_e > hf_b) ? (size_t)(hf_e - hf_b) : 0;
    size_t total_collections = (col_e > col_b) ? (size_t)(col_e - col_b) : 0;
    size_t total_entities = (ent_e > ent_b) ? (size_t)(ent_e - ent_b) : 0;
    size_t total_sites = (site_e > site_b) ? (size_t)(site_e - site_b) : 0;

    size_t alive_histfigs = 0;
    for (size_t i = 0; i < total_histfigs; i++) {
        uint8_t *hf = (uint8_t *)hf_b[i];
        if (*(int32_t *)(hf + HF_DIED_YR_OFF) == -1) alive_histfigs++;
    }

    I32Map type_counts, year_counts, hf_ev_counts;
    i32map_init(&type_counts, 512);
    i32map_init(&year_counts, 2048);
    i32map_init(&hf_ev_counts, 65536);

    Sha256 sha;
    sha256_init(&sha);
    int32_t stack_ids[64];

    for (size_t i = 0; i < total_events; i++) {
        uint8_t *ev = (uint8_t *)ev_b[i];
        int32_t id = *(int32_t *)(ev + EV_ID_OFF);
        int32_t yr = *(int32_t *)(ev + EV_YEAR_OFF);
        int32_t ty = ev_get_type(ev);

        i32map_inc(&type_counts, ty, 1);
        i32map_inc(&year_counts, yr, 1);

        int32_t *heap_ids = NULL;
        uint32_t u = extract_unique_hfids(ev, stack_ids, 64, &heap_ids);
        const int32_t *ids = heap_ids ? heap_ids : stack_ids;
        for (uint32_t j = 0; j < u; j++) {
            i32map_inc(&hf_ev_counts, ids[j], 1);
        }

        sha256_update(&sha, &id, 4);
        sha256_update(&sha, &ty, 4);
        sha256_update(&sha, &yr, 4);
        sha256_update(&sha, &u, 4);
        if (u > 0) sha256_update(&sha, ids, (size_t)u * 4u);

        if (heap_ids) free(heap_ids);
    }

    char sha_hex[65];
    sha256_final_hex(&sha, sha_hex);

    /* Gather per-histfig counts over world.history.figures */
    uint32_t *hf_cnts = total_histfigs ? (uint32_t *)malloc(total_histfigs * sizeof(uint32_t)) : NULL;
    uint64_t hf_sum = 0;
    for (size_t i = 0; i < total_histfigs; i++) {
        uint8_t *hf = (uint8_t *)hf_b[i];
        int32_t hfid = *(int32_t *)(hf + HF_ID_OFF);
        uint64_t c = i32map_get(&hf_ev_counts, hfid);
        uint32_t c32 = (c > 0xffffffffu) ? 0xffffffffu : (uint32_t)c;
        hf_cnts[i] = c32;
        hf_sum += c32;
    }
    if (total_histfigs > 1) qsort(hf_cnts, total_histfigs, sizeof(uint32_t), cmp_u32);
    uint32_t q50 = total_histfigs ? hf_cnts[(size_t)(0.50 * (double)(total_histfigs - 1) + 0.5)] : 0;
    uint32_t q90 = total_histfigs ? hf_cnts[(size_t)(0.90 * (double)(total_histfigs - 1) + 0.5)] : 0;
    uint32_t q99 = total_histfigs ? hf_cnts[(size_t)(0.99 * (double)(total_histfigs - 1) + 0.5)] : 0;
    uint32_t qmax = total_histfigs ? hf_cnts[total_histfigs - 1] : 0;
    double qmean = total_histfigs ? ((double)hf_sum / (double)total_histfigs) : 0.0;

    /* Sort map entries for deterministic JSON output */
    I32MapEntry *t_sorted = type_counts.len ? (I32MapEntry *)malloc(type_counts.len * sizeof(I32MapEntry)) : NULL;
    size_t ti = 0;
    for (size_t i = 0; i < type_counts.cap; i++) {
        if (type_counts.entries[i].used) t_sorted[ti++] = type_counts.entries[i];
    }
    if (ti > 1) qsort(t_sorted, ti, sizeof(I32MapEntry), cmp_map_entry);

    I32MapEntry *y_sorted = year_counts.len ? (I32MapEntry *)malloc(year_counts.len * sizeof(I32MapEntry)) : NULL;
    size_t yi = 0;
    for (size_t i = 0; i < year_counts.cap; i++) {
        if (year_counts.entries[i].used) y_sorted[yi++] = year_counts.entries[i];
    }
    if (yi > 1) qsort(y_sorted, yi, sizeof(I32MapEntry), cmp_map_entry);

    char tmp_path[MAX_PATH * 2 + 8];
    snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", g_dump_path);
    FILE *f = fopen(tmp_path, "wb");
    if (f) {
        fprintf(f, "{\n");
        fprintf(f, "  \"cur_year\": %d,\n", (int)cur_year);
        fprintf(f, "  \"total_events\": %zu,\n", total_events);
        fprintf(f, "  \"total_histfigs\": %zu,\n", total_histfigs);
        fprintf(f, "  \"alive_histfigs\": %zu,\n", alive_histfigs);
        fprintf(f, "  \"total_sites\": %zu,\n", total_sites);
        fprintf(f, "  \"total_entities\": %zu,\n", total_entities);
        fprintf(f, "  \"total_collections\": %zu,\n", total_collections);
        fprintf(f, "  \"event_type_counts\": {");
        for (size_t i = 0; i < ti; i++) {
            fprintf(f, "%s\n    \"%d\": %llu", (i ? "," : ""), (int)t_sorted[i].key, (unsigned long long)t_sorted[i].val);
        }
        fprintf(f, "%s},\n", ti ? "\n  " : "");
        fprintf(f, "  \"events_per_year\": {");
        for (size_t i = 0; i < yi; i++) {
            fprintf(f, "%s\n    \"%d\": %llu", (i ? "," : ""), (int)y_sorted[i].key, (unsigned long long)y_sorted[i].val);
        }
        fprintf(f, "%s},\n", yi ? "\n  " : "");
        fprintf(f, "  \"events_per_hf_quantiles\": {\n");
        fprintf(f, "    \"count\": %zu,\n", total_histfigs);
        fprintf(f, "    \"mean\": %.6f,\n", qmean);
        fprintf(f, "    \"p50\": %u,\n", q50);
        fprintf(f, "    \"p90\": %u,\n", q90);
        fprintf(f, "    \"p99\": %u,\n", q99);
        fprintf(f, "    \"max\": %u\n", qmax);
        fprintf(f, "  },\n");
        fprintf(f, "  \"event_stream_sha256\": \"%s\"\n", sha_hex);
        fprintf(f, "}\n");
        fclose(f);
        MoveFileExA(tmp_path, g_dump_path, MOVEFILE_REPLACE_EXISTING);
        if (g_log) {
            fprintf(g_log, "DUMPED %s events=%zu histfigs=%zu alive=%zu sha256=%s\n",
                    g_dump_path, total_events, total_histfigs, alive_histfigs, sha_hex);
            fflush(g_log);
        }
    } else if (g_log) {
        fprintf(g_log, "DUMP FAILED to open %s\n", tmp_path);
        fflush(g_log);
    }

    free(hf_cnts);
    free(t_sorted);
    free(y_sorted);
    free(type_counts.entries);
    free(year_counts.entries);
    free(hf_ev_counts.entries);
}

__asm__(
    ".text\n"
    ".globl dump_tramp\n"
    "dump_tramp:\n"
    "  push %rcx\n"
    "  push %rdx\n"
    "  push %r8\n"
    "  push %r9\n"
    "  sub $0x28, %rsp\n"
    "  call df_dump_world\n"
    "  add $0x28, %rsp\n"
    "  pop %r9\n"
    "  pop %r8\n"
    "  pop %rdx\n"
    "  pop %rcx\n"
    "  mov %rsp, %rax\n"
    "  push %rbp\n"
    "  push %r12\n"
    "  push %r13\n"
    "  push %r14\n"
    "  push %r15\n"
    "  jmp *dump_cont(%rip)\n");
extern void dump_tramp(void);

static int patch_jump(uint8_t *site, size_t site_len, const uint8_t *expect, size_t expect_len, void *target) {
    if (site_len < 12 || memcmp(site, expect, expect_len) != 0) return 0;
    uint8_t buf[16];
    buf[0] = 0x48;
    buf[1] = 0xb8;
    uint64_t addr = (uint64_t)(uintptr_t)target;
    memcpy(buf + 2, &addr, 8);
    buf[10] = 0xff;
    buf[11] = 0xe0;
    for (size_t i = 12; i < site_len; i++) buf[i] = 0x90;

    DWORD old = 0;
    if (!VirtualProtect(site, site_len, PAGE_EXECUTE_READWRITE, &old)) return 0;
    memcpy(site, buf, site_len);
    VirtualProtect(site, site_len, old, &old);
    FlushInstructionCache(GetCurrentProcess(), site, site_len);
    return 1;
}

static void install(void) {
    char path[MAX_PATH];
    g_base = (uint8_t *)GetModuleHandleA(NULL);
    const char *log_env = getenv("DF_ACCEL_LOG");
    if (log_env && log_env[0]) {
        g_log = fopen(log_env, "w");
    } else {
        GetModuleFileNameA(NULL, path, MAX_PATH);
        char *s = strrchr(path, '\\');
        if (s) strcpy(s + 1, "df_accel.log"); else strcpy(path, "df_accel.log");
        g_log = fopen(path, "w");
    }

    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)g_base;
    IMAGE_NT_HEADERS64 *nt = (IMAGE_NT_HEADERS64 *)(g_base + dos->e_lfanew);

    const char *enable_env = getenv("DF_ACCEL_ENABLE");
    const char *h1_env = getenv("DF_ACCEL_H1");
    const char *ver_env = getenv("DF_ACCEL_H1_VERIFY");
    const char *dump_env = getenv("DF_ACCEL_DUMP");

    int enable = (!enable_env || enable_env[0] != '0');
    int use_h1 = enable && (!h1_env || h1_env[0] != '0');
    g_verify = (ver_env && ver_env[0] == '1');
    if (dump_env && dump_env[0]) {
        snprintf(g_dump_path, sizeof(g_dump_path), "%s", dump_env);
    }

    if (g_log) {
        fprintf(g_log, "base=%p size=0x%x stamp=0x%x enable=%d h1=%d verify=%d dump=%s\n",
                (void *)g_base, (unsigned)nt->OptionalHeader.SizeOfImage,
                (unsigned)nt->FileHeader.TimeDateStamp, enable, use_h1, g_verify,
                g_dump_path[0] ? g_dump_path : "(none)");
        fflush(g_log);
    }

    if (nt->OptionalHeader.SizeOfImage != EXPECTED_IMAGE_SIZE ||
        nt->FileHeader.TimeDateStamp != EXPECTED_IMAGE_STAMP) {
        if (g_log) { fprintf(g_log, "REFUSED: image identity mismatch\n"); fflush(g_log); }
        return;
    }

    if (use_h1) {
        static const uint8_t h1_expect[12] = {
            0x48, 0x8b, 0x1d, 0x9f, 0xf0, 0x5b, 0x01,
            0x48, 0x8b, 0x3d, 0xa0, 0xf0
        };
        h1_cont = g_base + H1_CONT_RVA;
        if (patch_jump(g_base + H1_SITE_RVA, 12, h1_expect, sizeof(h1_expect), (void *)&h1_tramp)) {
            if (g_log) { fprintf(g_log, "PATCHED H1 rva=0x%x -> %p (cont=%p)\n", H1_SITE_RVA, (void *)&h1_tramp, h1_cont); fflush(g_log); }
        } else {
            if (g_log) { fprintf(g_log, "REFUSED H1: site bytes mismatch\n"); fflush(g_log); }
        }
    } else if (g_log) {
        fprintf(g_log, "H1 disabled (control or DF_ACCEL_H1=0)\n");
        fflush(g_log);
    }

    if (g_dump_path[0]) {
        static const uint8_t dump_expect[12] = {
            0x48, 0x8b, 0xc4,
            0x55,
            0x41, 0x54,
            0x41, 0x55,
            0x41, 0x56,
            0x41, 0x57
        };
        dump_cont = g_base + DUMP_CONT_RVA;
        if (patch_jump(g_base + DUMP_SITE_RVA, 12, dump_expect, sizeof(dump_expect), (void *)&dump_tramp)) {
            if (g_log) { fprintf(g_log, "PATCHED DUMP rva=0x%x -> %p (cont=%p)\n", DUMP_SITE_RVA, (void *)&dump_tramp, dump_cont); fflush(g_log); }
        } else {
            if (g_log) { fprintf(g_log, "REFUSED DUMP: site bytes mismatch\n"); fflush(g_log); }
        }
    }
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD why, LPVOID r) {
    (void)h; (void)r;
    if (why == DLL_PROCESS_ATTACH) {
        install();
    } else if (why == DLL_PROCESS_DETACH) {
        if (g_dump_path[0] && !g_dump_done && !r) {
            df_dump_world();
        }
        if (!r && g_tmp_vec.begin && g_base) {
            ((df_dealloc_fn)(g_base + DF_DEALLOC_RVA))(
                g_tmp_vec.begin, (size_t)(g_tmp_vec.cap_end - g_tmp_vec.begin), 4);
            g_tmp_vec.begin = g_tmp_vec.end = g_tmp_vec.cap_end = NULL;
        }
        if (g_log) {
            fprintf(g_log, "FINAL calls=%llu verified=%llu mismatch=%llu indexed=%llu ref_examined=%llu resets=%llu opaque_vt=%u\n",
                    (unsigned long long)g_calls, (unsigned long long)g_verified, (unsigned long long)g_mismatch,
                    (unsigned long long)g_events_indexed, (unsigned long long)g_events_ref,
                    (unsigned long long)g_resets, g_n_opaque_vt);
            fclose(g_log);
            g_log = NULL;
        }
    }
    return TRUE;
}
