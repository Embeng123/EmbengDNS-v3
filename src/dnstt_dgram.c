#include "dnstt_dgram.h"
#include <stdlib.h>
#include <string.h>
#include <noise/protocol.h>

/* Label info KDF (konstanta protokol, bukan log). */
static const uint8_t DGRAM_KDF_INFO[] = "embeng-dgram-v1"; /* 15 byte, tanpa NUL */

void dnstt_dgram_derive_key(const uint8_t hash32[32], uint8_t out32[32]) {
    memset(out32, 0, 32);
    if (!hash32) return;
    NoiseHashState *hhs = NULL;
    if (noise_hashstate_new_by_name(&hhs, "BLAKE2s") != NOISE_ERROR_NONE) return;
    /* noise-c menolak output2 == NULL (INVALID_PARAM) walau
     * output2_len == 0, jadi beri buffer dummy yang dibuang. */
    uint8_t dummy[32];
    int rc = noise_hashstate_hkdf(hhs, hash32, 32, DGRAM_KDF_INFO, 15,
                                  out32, 32, dummy, sizeof dummy);
    noise_hashstate_free(hhs);
    memset(dummy, 0, sizeof dummy);
    if (rc != NOISE_ERROR_NONE) memset(out32, 0, 32);
}

/* ================= cipher =================
 * noise-c menolak set_nonce yang mundur (state->n hanya boleh naik,
 * dan tiap encrypt/decrypt menaikkan n satu): satu CipherState yang
 * dipakai bersama untuk semua fragmen akan gagal begitu fragmen
 * datang tidak urut (idx 2 lalu idx 0) atau nonce yang sama dipakai
 * dua kali (uji deterministik). Karena itu TIAP encrypt/decrypt
 * memakai CipherState segar (new + init_key + set_nonce, lalu free):
 * nonce tetap persis seperti spesifikasi (deterministik dari
 * dir+dgram_id+frag_idx), ciphertext untuk plaintext+nonce yang sama
 * tetap identik, dan urutan fragmen bebas. Harga: satu key schedule
 * ChaChaPoly per fragmen — murah dibanding satu round-trip DNS. */
struct dnstt_dgram_cipher {
    uint8_t key[32];
    int dir; /* 0 = up, 1 = down */
};

static uint64_t dgram_nonce(int dir, uint32_t dgram_id, uint8_t frag_idx) {
    return ((uint64_t)(dir & 1) << 56) | ((uint64_t)dgram_id << 24) | ((uint64_t)frag_idx << 16);
}

/* Buat CipherState segar dengan nonce yang diminta. NULL bila gagal. */
static NoiseCipherState *dgram_fresh_cs(const uint8_t key[32], uint64_t nonce) {
    NoiseCipherState *cs = NULL;
    if (noise_cipherstate_new_by_name(&cs, "ChaChaPoly") != NOISE_ERROR_NONE) return NULL;
    if (noise_cipherstate_init_key(cs, key, 32) != NOISE_ERROR_NONE) {
        noise_cipherstate_free(cs);
        return NULL;
    }
    if (noise_cipherstate_set_nonce(cs, nonce) != NOISE_ERROR_NONE) {
        noise_cipherstate_free(cs);
        return NULL;
    }
    return cs;
}

dnstt_dgram_cipher *dnstt_dgram_cipher_new(const uint8_t key[32], int dir) {
    if (!key || (dir != 0 && dir != 1)) return NULL;
    dnstt_dgram_cipher *c = calloc(1, sizeof *c);
    if (!c) return NULL;
    memcpy(c->key, key, 32);
    c->dir = dir;
    return c;
}

void dnstt_dgram_cipher_free(dnstt_dgram_cipher *c) {
    if (!c) return;
    memset(c->key, 0, sizeof c->key);
    free(c);
}

static void put_u16be(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void put_u32be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}
static uint16_t get_u16be(const uint8_t *p) { return (uint16_t)(((uint16_t)p[0] << 8) | p[1]); }
static uint32_t get_u32be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

long dnstt_dgram_encrypt(dnstt_dgram_cipher *c, uint32_t dgram_id, uint8_t frag_idx, uint8_t frag_total,
                         const uint8_t peer_ip[4], uint16_t peer_port, uint16_t app_port,
                         const uint8_t *plaintext, size_t plaintext_len,
                         uint8_t *out, size_t cap) {
    if (!c || !peer_ip || !out) return -1;
    if (plaintext_len > DNSTT_DGRAM_MAX_PLAINTEXT) return -1;
    if (!plaintext && plaintext_len > 0) return -1;
    if (frag_total > 0 && frag_idx >= frag_total) return -1;
    size_t total = DNSTT_DGRAM_HDR_LEN + plaintext_len + DNSTT_DGRAM_TAG_LEN;
    if (cap < total) return -1;
    out[0] = 'D'; out[1] = 'G';
    put_u16be(out + 2, (uint16_t)total);
    put_u32be(out + 4, dgram_id);
    out[8] = frag_idx;
    out[9] = frag_total;
    memcpy(out + 10, peer_ip, 4);
    put_u16be(out + 14, peer_port);
    put_u16be(out + 16, app_port);
    out[18] = 0;
    if (plaintext_len > 0) memcpy(out + DNSTT_DGRAM_HDR_LEN, plaintext, plaintext_len);
    NoiseBuffer b;
    noise_buffer_set_inout(b, out + DNSTT_DGRAM_HDR_LEN, plaintext_len, plaintext_len + DNSTT_DGRAM_TAG_LEN);
    NoiseCipherState *cs = dgram_fresh_cs(c->key, dgram_nonce(c->dir, dgram_id, frag_idx));
    if (!cs) return -1;
    int ok = noise_cipherstate_encrypt_with_ad(cs, out + 2, DNSTT_DGRAM_HDR_LEN - 2, &b) == NOISE_ERROR_NONE &&
             b.size == plaintext_len + DNSTT_DGRAM_TAG_LEN;
    noise_cipherstate_free(cs);
    if (!ok) return -1;
    return (long)total;
}

int dnstt_dgram_parse_header(const uint8_t *frag, size_t frag_len,
                             uint32_t *dgram_id, uint8_t *frag_idx, uint8_t *frag_total,
                             uint8_t peer_ip[4], uint16_t *peer_port, uint16_t *app_port,
                             size_t *total_len) {
    if (!frag || frag_len < DNSTT_DGRAM_HDR_LEN) return -1;
    if (frag[0] != 'D' || frag[1] != 'G') return -1;
    size_t total = get_u16be(frag + 2);
    if (total < DNSTT_DGRAM_HDR_LEN + DNSTT_DGRAM_TAG_LEN) return -1;
    if (total != frag_len) return -1;
    if (dgram_id) *dgram_id = get_u32be(frag + 4);
    if (frag_idx) *frag_idx = frag[8];
    if (frag_total) *frag_total = frag[9];
    if (peer_ip) memcpy(peer_ip, frag + 10, 4);
    if (peer_port) *peer_port = get_u16be(frag + 14);
    if (app_port) *app_port = get_u16be(frag + 16);
    if (total_len) *total_len = total;
    return 0;
}

long dnstt_dgram_decrypt(dnstt_dgram_cipher *c, const uint8_t *frag, size_t frag_len,
                         uint32_t *dgram_id, uint8_t *frag_idx, uint8_t *frag_total,
                         uint8_t peer_ip[4], uint16_t *peer_port, uint16_t *app_port,
                         uint8_t *plaintext_out, size_t cap) {
    uint32_t id = 0;
    uint8_t fi = 0, ft = 0;
    uint8_t ip[4] = {0, 0, 0, 0};
    uint16_t pp = 0, ap = 0;
    size_t total = 0;
    if (dnstt_dgram_parse_header(frag, frag_len, &id, &fi, &ft, ip, &pp, &ap, &total) != 0) return -1;
    if (!c) return -1;
    size_t ct_len = total - DNSTT_DGRAM_HDR_LEN - DNSTT_DGRAM_TAG_LEN;
    if (ct_len > 0 && !plaintext_out) return -1;
    if (ct_len > cap) return -1;
    /* Dekripsi di buffer sementara (noise-c mendekripsi in-place). */
    uint8_t *tmp = malloc(ct_len + DNSTT_DGRAM_TAG_LEN); /* selalu >= 16 */
    if (!tmp) return -1;
    memcpy(tmp, frag + DNSTT_DGRAM_HDR_LEN, ct_len + DNSTT_DGRAM_TAG_LEN);
    NoiseBuffer b;
    noise_buffer_set_inout(b, tmp, ct_len + DNSTT_DGRAM_TAG_LEN, ct_len + DNSTT_DGRAM_TAG_LEN);
    long rc = -1;
    NoiseCipherState *cs = dgram_fresh_cs(c->key, dgram_nonce(c->dir, id, fi));
    if (cs) {
        if (noise_cipherstate_decrypt_with_ad(cs, frag + 2, DNSTT_DGRAM_HDR_LEN - 2, &b) == NOISE_ERROR_NONE &&
            b.size == ct_len) {
            if (ct_len > 0) memcpy(plaintext_out, tmp, ct_len);
            if (dgram_id) *dgram_id = id;
            if (frag_idx) *frag_idx = fi;
            if (frag_total) *frag_total = ft;
            if (peer_ip) memcpy(peer_ip, ip, 4);
            if (peer_port) *peer_port = pp;
            if (app_port) *app_port = ap;
            rc = (long)ct_len;
        }
        noise_cipherstate_free(cs);
    }
    memset(tmp, 0, ct_len + DNSTT_DGRAM_TAG_LEN);
    free(tmp);
    return rc;
}

long dnstt_dgram_build_poll(dnstt_dgram_cipher *c, uint8_t *out, size_t cap) {
    static const uint8_t zero_ip[4] = {0, 0, 0, 0};
    return dnstt_dgram_encrypt(c, 0, 0, 0, zero_ip, 0, 0, NULL, 0, out, cap);
}

int dnstt_dgram_is_poll(const uint8_t *frag, size_t frag_len) {
    if (!frag || frag_len < 10) return 0;
    return frag[9] == 0;
}

/* ================= ukuran fragmen ================= */
size_t dnstt_dgram_max_plaintext_up(int mtu) {
    if (mtu < 36) return 0;
    return (size_t)(mtu - 35);
}

size_t dnstt_dgram_max_plaintext_down_for_capacity(dnstt_mode mode, int capacity) {
    if (mode == DNSTT_MODE_AUTO) return 0;
    if (capacity < 0) return 0;
    int budget = capacity - (dnstt_mode_framed(mode) ? 2 : 0);
    if (budget < 36) return 0;
    size_t plain = (size_t)(budget - 35);
    if (plain > DNSTT_DGRAM_DOWN_FRAG_CAP) plain = DNSTT_DGRAM_DOWN_FRAG_CAP;
    return plain;
}

size_t dnstt_dgram_max_plaintext_down_limit(dnstt_mode mode, int limit) {
    if (mode == DNSTT_MODE_AUTO) return 0;
    if (limit < 512) limit = 512;
    if (limit > 4096) limit = 4096;
    /* Samakan clamp send_record server: mode jalur by.U
     * dijepit 1400 tanpa pengecualian EDNS 4096 (respons
     * ~4096 B terfragmentasi+hilang di seluler, lapangan
     * 2026-12-16), kalau tidak fragmen diukur untuk 1472
     * (cost 222) tapi budget respons 207 — tidak pernah muat. */
    if ((mode == DNSTT_MODE_A || mode == DNSTT_MODE_AAAA ||
         mode == DNSTT_MODE_NAPTR || mode == DNSTT_MODE_MX ||
         mode == DNSTT_MODE_SRV || mode == DNSTT_MODE_PTR ||
         mode == DNSTT_MODE_CNAME) && limit > 1232)
        limit = 1232;
    { size_t plain = dnstt_dgram_max_plaintext_down_for_capacity(
        mode, dnstt_server_mode_capacity(mode, limit)); if ((mode == DNSTT_MODE_A || mode == DNSTT_MODE_AAAA || mode == DNSTT_MODE_NAPTR || mode == DNSTT_MODE_MX || mode == DNSTT_MODE_SRV || mode == DNSTT_MODE_PTR || mode == DNSTT_MODE_CNAME) && plain > 64) plain -= 64; return plain; }
}

size_t dnstt_dgram_max_plaintext_down(dnstt_mode mode) {
    return dnstt_dgram_max_plaintext_down_limit(mode, 512);
}

/* ================= peta peer ================= */
void dnstt_dgram_peer_map_init(dnstt_dgram_peer_map *m) {
    if (m) memset(m, 0, sizeof *m);
}

static int peer_key_eq(const dnstt_dgram_peer_entry *e, const uint8_t ip[4], uint16_t port, uint16_t app_port) {
    return e->used && memcmp(e->ip, ip, 4) == 0 && e->port == port && e->app_port == app_port;
}

void dnstt_dgram_peer_map_put(dnstt_dgram_peer_map *m, const uint8_t ip[4], uint16_t port, uint16_t app_port,
                              const struct sockaddr_in *sender, uint32_t now_ms) {
    if (!m || !ip || !sender) return;
    for (int i = 0; i < DNSTT_DGRAM_PEER_MAP_SIZE; i++) {
        if (peer_key_eq(&m->e[i], ip, port, app_port)) {
            m->e[i].sender = *sender;
            m->e[i].last_seen_ms = now_ms;
            return;
        }
    }
    for (int i = 0; i < DNSTT_DGRAM_PEER_MAP_SIZE; i++) {
        if (!m->e[i].used) {
            m->e[i].used = 1;
            memcpy(m->e[i].ip, ip, 4);
            m->e[i].port = port;
            m->e[i].app_port = app_port;
            m->e[i].sender = *sender;
            m->e[i].last_seen_ms = now_ms;
            return;
        }
    }
    /* Penuh: timpa yang last_seen paling lama (umur terbesar). */
    int victim = 0;
    uint32_t max_age = 0;
    for (int i = 0; i < DNSTT_DGRAM_PEER_MAP_SIZE; i++) {
        uint32_t age = now_ms - m->e[i].last_seen_ms;
        if (age >= max_age) { max_age = age; victim = i; }
    }
    m->e[victim].used = 1;
    memcpy(m->e[victim].ip, ip, 4);
    m->e[victim].port = port;
    m->e[victim].app_port = app_port;
    m->e[victim].sender = *sender;
    m->e[victim].last_seen_ms = now_ms;
}

int dnstt_dgram_peer_map_get(dnstt_dgram_peer_map *m, const uint8_t ip[4], uint16_t port, uint16_t app_port,
                             struct sockaddr_in *sender_out) {
    if (!m || !ip || !sender_out) return -1;
    for (int i = 0; i < DNSTT_DGRAM_PEER_MAP_SIZE; i++) {
        if (peer_key_eq(&m->e[i], ip, port, app_port)) {
            *sender_out = m->e[i].sender;
            return 0;
        }
    }
    return -1;
}

void dnstt_dgram_peer_map_sweep(dnstt_dgram_peer_map *m, uint32_t now_ms) {
    if (!m) return;
    for (int i = 0; i < DNSTT_DGRAM_PEER_MAP_SIZE; i++) {
        if (m->e[i].used && (now_ms - m->e[i].last_seen_ms) >= DNSTT_DGRAM_PEER_TIMEOUT_MS)
            m->e[i].used = 0;
    }
}

int dnstt_dgram_peer_map_live_count(dnstt_dgram_peer_map *m, uint32_t now_ms) {
    if (!m) return 0;
    int n = 0;
    for (int i = 0; i < DNSTT_DGRAM_PEER_MAP_SIZE; i++) {
        if (m->e[i].used && (now_ms - m->e[i].last_seen_ms) < DNSTT_DGRAM_PEER_LIVE_MS)
            n++;
    }
    return n;
}

/* ================= reassembly ================= */
struct dgram_frag_node {
    uint8_t idx;
    size_t len;
    uint8_t *data;
    struct dgram_frag_node *next;
};

typedef struct {
    int used;
    uint8_t peer_ip[4];
    uint16_t peer_port, app_port;
    uint32_t dgram_id;
    uint8_t frag_total;
    uint32_t first_ms;
    int got;
    size_t total_len;
    struct dgram_frag_node *frags;
} dgram_reasm_slot;

struct dnstt_dgram_reasm {
    dgram_reasm_slot slots[DNSTT_DGRAM_REASM_MAX];
    /* Penghitung buangan downstream (diagnosa #66) — lihat
     * dnstt_dgram_reasm_drop_stats() di header. Ditulis feed/sweep,
     * dibaca getter; tanpa kunci sendiri (pemanggil sesi memegang
     * dgram_mu, tes satu thread). */
    uint64_t drop_expired;      /* slot dibersihkan karena kedaluwarsa */
    uint64_t drop_noslot;       /* tidak ada slot reassembly bebas */
    uint64_t drop_inconsistent; /* frag_total berubah di tengah datagram */
    uint64_t drop_other;        /* semua buangan -1 lain */
};

dnstt_dgram_reasm *dnstt_dgram_reasm_new(void) {
    return calloc(1, sizeof(dnstt_dgram_reasm));
}

static void reasm_slot_clear(dgram_reasm_slot *s) {
    struct dgram_frag_node *n = s->frags;
    while (n) {
        struct dgram_frag_node *nx = n->next;
        free(n->data);
        free(n);
        n = nx;
    }
    memset(s, 0, sizeof *s);
}

void dnstt_dgram_reasm_free(dnstt_dgram_reasm *r) {
    if (!r) return;
    for (int i = 0; i < DNSTT_DGRAM_REASM_MAX; i++)
        if (r->slots[i].used) reasm_slot_clear(&r->slots[i]);
    free(r);
}

int dnstt_dgram_reasm_sweep(dnstt_dgram_reasm *r, uint32_t now_ms) {
    if (!r) return 0;
    int n = 0;
    for (int i = 0; i < DNSTT_DGRAM_REASM_MAX; i++) {
        if (r->slots[i].used && (now_ms - r->slots[i].first_ms) > DNSTT_DGRAM_REASM_TIMEOUT_MS) {
            reasm_slot_clear(&r->slots[i]);
            n++;
        }
    }
    r->drop_expired += (uint64_t)n;
    return n;
}

void dnstt_dgram_reasm_drop_stats(dnstt_dgram_reasm *r, uint64_t *expired_out, uint64_t *noslot_out,
                                  uint64_t *inconsistent_out, uint64_t *other_out) {
    if (!r) return;
    if (expired_out) *expired_out = r->drop_expired;
    if (noslot_out) *noslot_out = r->drop_noslot;
    if (inconsistent_out) *inconsistent_out = r->drop_inconsistent;
    if (other_out) *other_out = r->drop_other;
}

int dnstt_dgram_reasm_feed(dnstt_dgram_reasm *r, uint32_t dgram_id, uint8_t frag_idx, uint8_t frag_total,
                           const uint8_t peer_ip[4], uint16_t peer_port, uint16_t app_port,
                           const uint8_t *plaintext, size_t plaintext_len, uint32_t now_ms,
                           uint8_t *out_datagram, size_t cap,
                           uint8_t peer_ip_out[4], uint16_t *peer_port_out, uint16_t *app_port_out,
                           size_t *out_len) {
    if (!r || !peer_ip || !out_datagram || !peer_ip_out || !peer_port_out || !app_port_out || !out_len)
        return -1;
    if (frag_total == 0) { r->drop_other++; return -1; } /* poll bukan data */
    if (frag_idx >= frag_total) { r->drop_other++; return -1; }
    if (plaintext_len > DNSTT_DGRAM_MAX_PLAINTEXT) { r->drop_other++; return -1; }
    if (!plaintext && plaintext_len > 0) { r->drop_other++; return -1; }
    /* Cari slot yang cocok; slot kedaluwarsa diperlakukan sebagai baru. */
    dgram_reasm_slot *slot = NULL;
    for (int i = 0; i < DNSTT_DGRAM_REASM_MAX; i++) {
        dgram_reasm_slot *s = &r->slots[i];
        if (!s->used) continue;
        if (s->dgram_id == dgram_id && s->peer_port == peer_port && s->app_port == app_port &&
            memcmp(s->peer_ip, peer_ip, 4) == 0) {
            if ((now_ms - s->first_ms) > DNSTT_DGRAM_REASM_TIMEOUT_MS) {
                reasm_slot_clear(s);
                r->drop_expired++; /* fragmen lama dibuang: kedaluwarsa */
            } else
                slot = s;
            break;
        }
    }
    if (!slot) {
        for (int i = 0; i < DNSTT_DGRAM_REASM_MAX; i++) {
            if (!r->slots[i].used) { slot = &r->slots[i]; break; }
        }
        if (!slot) { r->drop_noslot++; return -1; } /* tidak ada slot bebas: fragmen dibuang */
        slot->used = 1;
        memcpy(slot->peer_ip, peer_ip, 4);
        slot->peer_port = peer_port;
        slot->app_port = app_port;
        slot->dgram_id = dgram_id;
        slot->frag_total = frag_total;
        slot->first_ms = now_ms;
        slot->got = 0;
        slot->total_len = 0;
        slot->frags = NULL;
    }
    if (slot->frag_total != frag_total) { /* tidak konsisten: buang datagram */
        reasm_slot_clear(slot);
        r->drop_inconsistent++;
        return -1;
    }
    for (struct dgram_frag_node *n = slot->frags; n; n = n->next)
        if (n->idx == frag_idx) return 0; /* duplikat: buang fragmen saja */
    if (slot->total_len + plaintext_len > DNSTT_DGRAM_MAX_PLAINTEXT) {
        reasm_slot_clear(slot);
        r->drop_other++;
        return -1;
    }
    struct dgram_frag_node *node = malloc(sizeof *node);
    if (!node) { r->drop_other++; return -1; }
    node->data = malloc(plaintext_len ? plaintext_len : 1);
    if (!node->data) { free(node); r->drop_other++; return -1; }
    if (plaintext_len > 0) memcpy(node->data, plaintext, plaintext_len);
    node->idx = frag_idx;
    node->len = plaintext_len;
    node->next = slot->frags;
    slot->frags = node;
    slot->got++;
    slot->total_len += plaintext_len;
    if (slot->got < slot->frag_total) return 0;
    /* Lengkap: susun menurut frag_idx. */
    if (slot->total_len > cap) {
        reasm_slot_clear(slot);
        r->drop_other++;
        return -1;
    }
    size_t off = 0;
    for (int idx = 0; idx < slot->frag_total; idx++) {
        struct dgram_frag_node *found = NULL;
        for (struct dgram_frag_node *n = slot->frags; n; n = n->next)
            if (n->idx == idx) { found = n; break; }
        if (!found) { /* tidak mungkin (got == total, idx unik) — jaga-jaga */
            reasm_slot_clear(slot);
            r->drop_other++;
            return -1;
        }
        memcpy(out_datagram + off, found->data, found->len);
        off += found->len;
    }
    memcpy(peer_ip_out, slot->peer_ip, 4);
    *peer_port_out = slot->peer_port;
    *app_port_out = slot->app_port;
    *out_len = slot->total_len;
    reasm_slot_clear(slot);
    return 1;
}
