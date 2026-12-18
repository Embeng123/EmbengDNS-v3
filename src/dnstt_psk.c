#include "dnstt_psk.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <noise/protocol.h>
#define PSK_CHUNK 4096
#define PSK_MAXMSG 65535
#define PSK_SALT_LEN 16
#define PSK_PROOF_LEN 13 /* "embeng-psk-v1" */
struct dnstt_psk {
    dnstt_io io;
    NoiseCipherState *send_cs;
    NoiseCipherState *recv_cs;
    uint8_t dgram_key[32];
    uint8_t plain[PSK_MAXMSG];
    size_t plain_len, plain_off;
};
static int sys_rng(uint8_t *buf, size_t len) {
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f) return -1;
    size_t got = fread(buf, 1, len, f);
    fclose(f);
    return got == len ? 0 : -1;
}
static int send_frame(dnstt_psk *p, const uint8_t *buf, size_t len) {
    uint8_t hdr[2] = { (uint8_t)(len >> 8), (uint8_t)len };
    if (p->io.write_all(p->io.ctx, hdr, 2) != 0) return -1;
    return p->io.write_all(p->io.ctx, buf, len);
}
static int recv_frame(dnstt_psk *p, uint8_t *buf, size_t *len_out) {
    uint8_t hdr[2];
    if (p->io.read_exact(p->io.ctx, hdr, 2) != 0) return -1;
    size_t len = ((size_t)hdr[0] << 8) | hdr[1];
    if (len > PSK_MAXMSG) return -1;
    if (len && p->io.read_exact(p->io.ctx, buf, len) != 0) return -1;
    *len_out = len;
    return 0;
}
/* HKDF-BLAKE2s lewat hashstate noise-c, pola sama dnstt_dgram.c.
 * noise-c tidak punya parameter salt: salt digabung ke IKM
 * (PSK||salt) — setara untuk tujuan pemisahan sesi di sini. */
static int hkdf(const uint8_t *ikm, size_t ikm_len,
                const uint8_t *salt, size_t salt_len,
                const char *info, uint8_t out[32]) {
    uint8_t joined[32 + 2 * PSK_SALT_LEN];
    if (ikm_len + salt_len > sizeof joined) return -1;
    memcpy(joined, ikm, ikm_len);
    memcpy(joined + ikm_len, salt, salt_len);
    NoiseHashState *hs = NULL;
    if (noise_hashstate_new_by_name(&hs, "BLAKE2s") != NOISE_ERROR_NONE) return -1;
    uint8_t dummy[32]; /* noise-c menolak output2 NULL */
    int rc = noise_hashstate_hkdf(hs, joined, ikm_len + salt_len,
                                  (const uint8_t *)info, strlen(info),
                                  out, 32, dummy, sizeof dummy);
    noise_hashstate_free(hs);
    memset(joined, 0, sizeof joined);
    memset(dummy, 0, sizeof dummy);
    return rc == NOISE_ERROR_NONE ? 0 : -1;
}
static NoiseCipherState *cs_new(const uint8_t key[32]) {
    NoiseCipherState *cs = NULL;
    if (noise_cipherstate_new_by_name(&cs, "ChaChaPoly") != NOISE_ERROR_NONE) return NULL;
    if (noise_cipherstate_init_key(cs, key, 32) != NOISE_ERROR_NONE) {
        noise_cipherstate_free(cs);
        return NULL;
    }
    return cs;
}
/* Proof: AEAD teks tetap, nonce khusus di luar counter data. */
static int proof_make(const uint8_t key[32], const char *text,
                      uint8_t out[PSK_PROOF_LEN + 16]) {
    NoiseCipherState *cs = cs_new(key);
    if (!cs) return -1;
    noise_cipherstate_set_nonce(cs, UINT64_MAX - 1);
    memcpy(out, text, PSK_PROOF_LEN);
    NoiseBuffer b;
    noise_buffer_set_inout(b, out, PSK_PROOF_LEN, PSK_PROOF_LEN + 16);
    int rc = noise_cipherstate_encrypt(cs, &b);
    noise_cipherstate_free(cs);
    return rc == NOISE_ERROR_NONE && b.size == PSK_PROOF_LEN + 16 ? 0 : -1;
}
static int proof_check(const uint8_t key[32], const char *text,
                       const uint8_t in[PSK_PROOF_LEN + 16]) {
    NoiseCipherState *cs = cs_new(key);
    if (!cs) return -1;
    noise_cipherstate_set_nonce(cs, UINT64_MAX - 1);
    uint8_t buf[PSK_PROOF_LEN + 16];
    memcpy(buf, in, sizeof buf);
    NoiseBuffer b;
    noise_buffer_set_inout(b, buf, sizeof buf, sizeof buf);
    int rc = noise_cipherstate_decrypt(cs, &b);
    noise_cipherstate_free(cs);
    if (rc != NOISE_ERROR_NONE || b.size != PSK_PROOF_LEN) return -1;
    return memcmp(buf, text, PSK_PROOF_LEN) == 0 ? 0 : -1;
}
static dnstt_psk *psk_alloc(const dnstt_io *io) {
    dnstt_psk *p = calloc(1, sizeof *p);
    if (p) p->io = *io;
    return p;
}
/* Turunkan kunci arah + datagram dari PSK dan kedua salt. */
static int derive(dnstt_psk *p, const uint8_t psk[32],
                  const uint8_t salt_c[PSK_SALT_LEN],
                  const uint8_t salt_s[PSK_SALT_LEN], int is_client) {
    uint8_t salt[2 * PSK_SALT_LEN], kc[32], ks[32];
    memcpy(salt, salt_c, PSK_SALT_LEN);
    memcpy(salt + PSK_SALT_LEN, salt_s, PSK_SALT_LEN);
    if (hkdf(psk, 32, salt, sizeof salt, "embeng-psk-v1 c2s", kc) != 0) return -1;
    if (hkdf(psk, 32, salt, sizeof salt, "embeng-psk-v1 s2c", ks) != 0) return -1;
    if (hkdf(psk, 32, salt, sizeof salt, "embeng-dgram-v2", p->dgram_key) != 0) return -1;
    p->send_cs = cs_new(is_client ? kc : ks);
    p->recv_cs = cs_new(is_client ? ks : kc);
    memset(kc, 0, sizeof kc); memset(ks, 0, sizeof ks);
    return p->send_cs && p->recv_cs ? 0 : -1;
}
dnstt_psk *dnstt_psk_client_new(const dnstt_io *io, const uint8_t psk[32]) {
    dnstt_psk *p = psk_alloc(io);
    if (!p) return NULL;
    uint8_t salt_c[PSK_SALT_LEN], hello[PSK_SALT_LEN + PSK_PROOF_LEN + 16];
    uint8_t msg[PSK_MAXMSG]; size_t len;
    /* Kunci proof client diturunkan dari salt_c saja supaya server
     * bisa verifikasi sebelum salt_s ada; kunci sesi penuh tetap
     * dari kedua salt (anti-replay di sisi data). */
    uint8_t kproof[32];
    if (sys_rng(salt_c, sizeof salt_c) != 0) goto fail;
    if (hkdf(psk, 32, salt_c, sizeof salt_c, "embeng-psk-v1 proof-c", kproof) != 0) goto fail;
    memcpy(hello, salt_c, PSK_SALT_LEN);
    if (proof_make(kproof, "embeng-psk-v1", hello + PSK_SALT_LEN) != 0) goto fail;
    memset(kproof, 0, sizeof kproof);
    if (send_frame(p, hello, sizeof hello) != 0) goto fail;
    if (recv_frame(p, msg, &len) != 0) goto fail;
    if (len != PSK_SALT_LEN + PSK_PROOF_LEN + 16) goto fail;
    if (derive(p, psk, salt_c, msg, 1) != 0) goto fail;
    /* Proof server memakai kunci s2c sesi: replay jawaban lama
     * gagal karena salt_c kita baru. */
    {
        uint8_t salt[2 * PSK_SALT_LEN], ks[32];
        memcpy(salt, salt_c, PSK_SALT_LEN);
        memcpy(salt + PSK_SALT_LEN, msg, PSK_SALT_LEN);
        if (hkdf(psk, 32, salt, sizeof salt, "embeng-psk-v1 s2c", ks) != 0) goto fail;
        int ok = proof_check(ks, "embeng-psk-v1", msg + PSK_SALT_LEN);
        memset(ks, 0, sizeof ks);
        if (ok != 0) goto fail;
    }
    return p;
fail:
    dnstt_psk_free(p);
    return NULL;
}
dnstt_psk *dnstt_psk_server_new(const dnstt_io *io, const uint8_t psk[32]) {
    dnstt_psk *p = psk_alloc(io);
    if (!p) return NULL;
    uint8_t msg[PSK_MAXMSG]; size_t len;
    uint8_t salt_s[PSK_SALT_LEN], reply[PSK_SALT_LEN + PSK_PROOF_LEN + 16];
    uint8_t kproof[32];
    if (recv_frame(p, msg, &len) != 0) goto fail;
    if (len != PSK_SALT_LEN + PSK_PROOF_LEN + 16) goto fail;
    if (hkdf(psk, 32, msg, PSK_SALT_LEN, "embeng-psk-v1 proof-c", kproof) != 0) goto fail;
    int ok = proof_check(kproof, "embeng-psk-v1", msg + PSK_SALT_LEN);
    memset(kproof, 0, sizeof kproof);
    if (ok != 0) goto fail; /* PSK salah/replay sampah: diam, putus */
    if (sys_rng(salt_s, sizeof salt_s) != 0) goto fail;
    if (derive(p, psk, msg, salt_s, 0) != 0) goto fail;
    {
        uint8_t salt[2 * PSK_SALT_LEN], ks[32];
        memcpy(salt, msg, PSK_SALT_LEN);
        memcpy(salt + PSK_SALT_LEN, salt_s, PSK_SALT_LEN);
        if (hkdf(psk, 32, salt, sizeof salt, "embeng-psk-v1 s2c", ks) != 0) goto fail;
        memcpy(reply, salt_s, PSK_SALT_LEN);
        ok = proof_make(ks, "embeng-psk-v1", reply + PSK_SALT_LEN);
        memset(ks, 0, sizeof ks);
        if (ok != 0) goto fail;
    }
    if (send_frame(p, reply, sizeof reply) != 0) goto fail;
    return p;
fail:
    dnstt_psk_free(p);
    return NULL;
}
int dnstt_psk_gen(uint8_t psk_out[32]) { return sys_rng(psk_out, 32); }
int dnstt_psk_write(dnstt_psk *p, const uint8_t *buf, size_t len) {
    uint8_t enc[PSK_CHUNK + 16]; /* lokal, bukan static: anti race antar sesi */
    while (len > 0) {
        size_t chunk = len > PSK_CHUNK ? PSK_CHUNK : len;
        memcpy(enc, buf, chunk);
        NoiseBuffer b; noise_buffer_set_inout(b, enc, chunk, sizeof enc);
        if (noise_cipherstate_encrypt(p->send_cs, &b) != NOISE_ERROR_NONE) return -1;
        if (send_frame(p, enc, b.size) != 0) return -1;
        buf += chunk; len -= chunk;
    }
    return 0;
}
int dnstt_psk_read(dnstt_psk *p, uint8_t *buf, size_t len) {
    uint8_t enc[PSK_MAXMSG];
    while (len > 0) {
        if (p->plain_off >= p->plain_len) {
            size_t elen;
            if (recv_frame(p, enc, &elen) != 0) return -1;
            NoiseBuffer b; noise_buffer_set_inout(b, enc, elen, sizeof enc);
            if (noise_cipherstate_decrypt(p->recv_cs, &b) != NOISE_ERROR_NONE) return -1;
            memcpy(p->plain, enc, b.size);
            p->plain_len = b.size; p->plain_off = 0;
            if (b.size == 0) continue;
        }
        size_t avail = p->plain_len - p->plain_off;
        size_t take = avail < len ? avail : len;
        memcpy(buf, p->plain + p->plain_off, take);
        p->plain_off += take; buf += take; len -= take;
    }
    return 0;
}
void dnstt_psk_free(dnstt_psk *p) {
    if (!p) return;
    if (p->send_cs) noise_cipherstate_free(p->send_cs);
    if (p->recv_cs) noise_cipherstate_free(p->recv_cs);
    memset(p->dgram_key, 0, sizeof p->dgram_key);
    free(p);
}
int dnstt_psk_dgram_key(dnstt_psk *p, uint8_t out32[32]) {
    if (!p || !out32) return -1;
    memcpy(out32, p->dgram_key, 32);
    return 0;
}

/* ===== PSK per paket (ENet) ===== */
#include <pthread.h>
struct dnstt_psk_pkt {
    uint8_t psk[32]; /* disimpan selama sesi: re-handshake bila sesi
                      * lawan dibuat ulang di tengah connect (lihat
                      * client_finish); di-nol-kan di pkt_free */
    uint8_t salt_c[PSK_SALT_LEN];
    uint8_t salt_s[PSK_SALT_LEN];
    int have_salt_s;
    int is_client;
    int ready;
    NoiseCipherState *send_cs, *recv_cs;
    uint8_t dgram_key[32];
    uint32_t send_ctr;
    uint32_t recv_max;      /* counter tertinggi diterima */
    uint8_t recv_win[128];  /* bitmap 1024 counter di bawah recv_max */
    int recv_any;
    pthread_mutex_t mu;
};
static dnstt_psk_pkt *pkt_alloc(const uint8_t psk[32], int is_client) {
    dnstt_psk_pkt *st = calloc(1, sizeof *st);
    if (!st) return NULL;
    memcpy(st->psk, psk, 32);
    st->is_client = is_client;
    pthread_mutex_init(&st->mu, NULL);
    return st;
}
static int pkt_derive(dnstt_psk_pkt *st, const uint8_t salt_s[PSK_SALT_LEN]) {
    memcpy(st->salt_s, salt_s, PSK_SALT_LEN);
    st->have_salt_s = 1;
    uint8_t salt[2 * PSK_SALT_LEN], kc[32], ks[32];
    memcpy(salt, st->salt_c, PSK_SALT_LEN);
    memcpy(salt + PSK_SALT_LEN, salt_s, PSK_SALT_LEN);
    if (hkdf(st->psk, 32, salt, sizeof salt, "embeng-psk-v1 c2s", kc) != 0) return -1;
    if (hkdf(st->psk, 32, salt, sizeof salt, "embeng-psk-v1 s2c", ks) != 0) return -1;
    if (hkdf(st->psk, 32, salt, sizeof salt, "embeng-dgram-v2", st->dgram_key) != 0) return -1;
    st->send_cs = cs_new(st->is_client ? kc : ks);
    st->recv_cs = cs_new(st->is_client ? ks : kc);
    memset(kc, 0, sizeof kc); memset(ks, 0, sizeof ks);
    if (!st->send_cs || !st->recv_cs) return -1;
    /* ready TIDAK disetel di sini: pemanggil menyetelnya hanya
     * sesudah proof lawan terverifikasi (client_finish) atau
     * proof client sudah terverifikasi sebelum derive (server).
     * Dulu ready=1 di sini, sebelum proof server dicek, dan
     * encrypt/decrypt memeriksa ready di luar mutex: paket lain
     * bisa memakai cipher yang belum terautentikasi / sedang
     * diganti. */
    return 0;
}
int dnstt_psk_pkt_client_hello(const uint8_t psk[32], uint8_t hello[DNSTT_PSK_HELLO_LEN],
                               dnstt_psk_pkt **state_out) {
    dnstt_psk_pkt *st = pkt_alloc(psk, 1);
    if (!st) return -1;
    uint8_t kproof[32];
    if (sys_rng(st->salt_c, PSK_SALT_LEN) != 0) goto fail;
    if (hkdf(psk, 32, st->salt_c, PSK_SALT_LEN, "embeng-psk-v1 proof-c", kproof) != 0) goto fail;
    memcpy(hello, st->salt_c, PSK_SALT_LEN);
    if (proof_make(kproof, "embeng-psk-v1", hello + PSK_SALT_LEN) != 0) { memset(kproof,0,32); goto fail; }
    memset(kproof, 0, sizeof kproof);
    *state_out = st;
    return 0;
fail:
    dnstt_psk_pkt_free(st);
    return -1;
}
int dnstt_psk_pkt_client_finish(dnstt_psk_pkt *st, const uint8_t *reply, size_t len) {
    if (!st || len != DNSTT_PSK_HELLO_LEN) return -1;
    /* Seluruh transisi re-key di bawah satu mutex yang sama dengan
     * encrypt/decrypt/dgram_key: tidak ada jendela cipher setengah
     * diganti atau ready sebelum proof terverifikasi. */
    pthread_mutex_lock(&st->mu);
    /* Reply duplikat dari sesi server yang sama (salt_s sama):
     * abaikan. Salt_s BEDA = sesi server dibuat ulang di tengah
     * connect (deadline/reaper) — kunci lama tidak akan pernah
     * diterima server baru, jadi turunkan ulang + reset counter/
     * replay. Tanpa ini client terjebak selamanya mengirim paket
     * 'E' berkunci lama ke sesi yang menunggu hello. */
    /* Verifikasi proof SEBELUM menyentuh kunci aktif: reply basi/asing (salt_c beda) tidak boleh menghancurkan sesi jalan (dulu cs dibuang dulu, proof gagal -> ready=0 -> data kode=-3). */ { uint8_t salt0[2 * PSK_SALT_LEN], ks0[32]; memcpy(salt0, st->salt_c, PSK_SALT_LEN); memcpy(salt0 + PSK_SALT_LEN, reply, PSK_SALT_LEN); int ok0 = -1; if (hkdf(st->psk, 32, salt0, sizeof salt0, "embeng-psk-v1 s2c", ks0) == 0) { ok0 = proof_check(ks0, "embeng-psk-v1", reply + PSK_SALT_LEN); memset(ks0, 0, sizeof ks0); } if (ok0 != 0) { pthread_mutex_unlock(&st->mu); return -1; } }     if (st->ready && st->have_salt_s &&
        memcmp(st->salt_s, reply, PSK_SALT_LEN) == 0) {
        pthread_mutex_unlock(&st->mu);
        return 0;
    }
    if (st->send_cs) { noise_cipherstate_free(st->send_cs); st->send_cs = NULL; }
    if (st->recv_cs) { noise_cipherstate_free(st->recv_cs); st->recv_cs = NULL; }
    st->ready = 0;
    st->send_ctr = 0;
    st->recv_max = 0;
    st->recv_any = 0;
    memset(st->recv_win, 0, sizeof st->recv_win);
    memset(st->dgram_key, 0, sizeof st->dgram_key);
    if (pkt_derive(st, reply) != 0) {
        pthread_mutex_unlock(&st->mu);
        return -1;
    }
    uint8_t salt[2 * PSK_SALT_LEN], ks[32];
    memcpy(salt, st->salt_c, PSK_SALT_LEN);
    memcpy(salt + PSK_SALT_LEN, reply, PSK_SALT_LEN);
    int ok = -1;
    if (hkdf(st->psk, 32, salt, sizeof salt, "embeng-psk-v1 s2c", ks) == 0) {
        ok = proof_check(ks, "embeng-psk-v1", reply + PSK_SALT_LEN);
        memset(ks, 0, sizeof ks);
    }
    if (ok != 0) {
        /* Proof gagal: cipher turunan dibuang, ready tetap 0. */
        if (st->send_cs) { noise_cipherstate_free(st->send_cs); st->send_cs = NULL; }
        if (st->recv_cs) { noise_cipherstate_free(st->recv_cs); st->recv_cs = NULL; }
        st->have_salt_s = 0;
        memset(st->dgram_key, 0, sizeof st->dgram_key);
        pthread_mutex_unlock(&st->mu);
        return -1;
    }
    st->ready = 1; /* hanya sesudah proof terverifikasi */
    pthread_mutex_unlock(&st->mu);
    return 0;
}
int dnstt_psk_pkt_server_hello(const uint8_t psk[32], const uint8_t *hello, size_t len,
                               uint8_t reply[DNSTT_PSK_HELLO_LEN],
                               dnstt_psk_pkt **state_out) {
    if (len != DNSTT_PSK_HELLO_LEN) return -1;
    uint8_t kproof[32];
    if (hkdf(psk, 32, hello, PSK_SALT_LEN, "embeng-psk-v1 proof-c", kproof) != 0) return -1;
    int ok = proof_check(kproof, "embeng-psk-v1", hello + PSK_SALT_LEN);
    memset(kproof, 0, sizeof kproof);
    if (ok != 0) return -1;
    dnstt_psk_pkt *st = pkt_alloc(psk, 0);
    if (!st) return -1;
    memcpy(st->salt_c, hello, PSK_SALT_LEN);
    uint8_t salt_s[PSK_SALT_LEN];
    if (sys_rng(salt_s, sizeof salt_s) != 0) goto fail;
    if (pkt_derive(st, salt_s) != 0) goto fail;
    st->ready = 1; /* proof client sudah terverifikasi di atas */
    {
        uint8_t salt[2 * PSK_SALT_LEN], ks[32];
        memcpy(salt, st->salt_c, PSK_SALT_LEN);
        memcpy(salt + PSK_SALT_LEN, salt_s, PSK_SALT_LEN);
        if (hkdf(psk, 32, salt, sizeof salt, "embeng-psk-v1 s2c", ks) != 0) goto fail;
        memcpy(reply, salt_s, PSK_SALT_LEN);
        ok = proof_make(ks, "embeng-psk-v1", reply + PSK_SALT_LEN);
        memset(ks, 0, sizeof ks);
        if (ok != 0) goto fail;
    }
    *state_out = st;
    return 0;
fail:
    dnstt_psk_pkt_free(st);
    return -1;
}
long dnstt_psk_pkt_encrypt(dnstt_psk_pkt *st, const uint8_t *plain, size_t len,
                           uint8_t *out, size_t cap) {
    if (!st || cap < len + 4 + 16) return -1;
    pthread_mutex_lock(&st->mu);
    if (!st->ready || !st->send_cs) { pthread_mutex_unlock(&st->mu); return -1; }
    uint32_t ctr = st->send_ctr++;
    out[0] = (uint8_t)ctr; out[1] = (uint8_t)(ctr >> 8);
    out[2] = (uint8_t)(ctr >> 16); out[3] = (uint8_t)(ctr >> 24);
    memcpy(out + 4, plain, len);
    noise_cipherstate_set_nonce(st->send_cs, ctr);
    NoiseBuffer b; noise_buffer_set_inout(b, out + 4, len, cap - 4);
    int rc = noise_cipherstate_encrypt(st->send_cs, &b);
    pthread_mutex_unlock(&st->mu);
    return rc == NOISE_ERROR_NONE ? (long)(4 + b.size) : -1;
}
long dnstt_psk_pkt_decrypt(dnstt_psk_pkt *st, const uint8_t *pkt, size_t len,
                           uint8_t *out, size_t cap) {
    if (!st || len < 4 + 16 || cap < len - 4 - 16) return -1;
    uint32_t ctr = (uint32_t)pkt[0] | ((uint32_t)pkt[1] << 8) |
                   ((uint32_t)pkt[2] << 16) | ((uint32_t)pkt[3] << 24);
    pthread_mutex_lock(&st->mu);
    if (!st->ready || !st->recv_cs) { pthread_mutex_unlock(&st->mu); return -1; }
    /* Replay window: tolak counter yang sudah pernah diterima. */
    if (st->recv_any) {
        if (ctr <= st->recv_max) {
            uint32_t back = st->recv_max - ctr;
            if (back >= 1024) { pthread_mutex_unlock(&st->mu); return -3; }
            if (st->recv_win[back / 8] & (1u << (back % 8))) { pthread_mutex_unlock(&st->mu); return -2; } if (0) {
                pthread_mutex_unlock(&st->mu); return -1;
            }
        }
    }
    memcpy(out, pkt + 4, len - 4);
    noise_cipherstate_set_nonce(st->recv_cs, ctr);
    NoiseBuffer b; noise_buffer_set_inout(b, out, len - 4, cap);
    int rc = noise_cipherstate_decrypt(st->recv_cs, &b);
    if (rc != NOISE_ERROR_NONE) { pthread_mutex_unlock(&st->mu); return -1; }
    if (!st->recv_any || ctr > st->recv_max) {
        uint32_t shift = st->recv_any ? ctr - st->recv_max : 0;
        if (shift >= 1024) memset(st->recv_win, 0, sizeof st->recv_win);
        else if (shift > 0) {
            /* geser bitmap: bit i (jarak dari max) -> i+shift */
            uint8_t nw[128]; memset(nw, 0, sizeof nw);
            for (uint32_t i = 0; i + shift < 1024; i++)
                if (st->recv_win[i / 8] & (1u << (i % 8)))
                    nw[(i + shift) / 8] |= (uint8_t)(1u << ((i + shift) % 8));
            memcpy(st->recv_win, nw, sizeof nw);
        }
        st->recv_max = ctr;
        st->recv_any = 1;
        st->recv_win[0] |= 1;
    } else {
        uint32_t back = st->recv_max - ctr;
        st->recv_win[back / 8] |= (uint8_t)(1u << (back % 8));
    }
    pthread_mutex_unlock(&st->mu);
    return (long)b.size;
}
int dnstt_psk_pkt_dgram_key(dnstt_psk_pkt *st, uint8_t out32[32]) {
    if (!st || !out32) return -1;
    pthread_mutex_lock(&st->mu);
    if (!st->ready) { pthread_mutex_unlock(&st->mu); return -1; }
    memcpy(out32, st->dgram_key, 32);
    pthread_mutex_unlock(&st->mu);
    return 0;
}
/* Verifikasi proof hello client TANPA mengalokasikan state/sesi:
 * server memakai ini sebelum membuat sesi ENet+thread, supaya
 * paket sampah/PSK salah tidak bisa memaksa alokasi (resource
 * exhaustion + sesi zombie). 0 = proof valid. */
int dnstt_psk_pkt_server_verify(const uint8_t psk[32],
                                const uint8_t *hello, size_t len) {
    if (!psk || !hello || len != DNSTT_PSK_HELLO_LEN) return -1;
    uint8_t kproof[32];
    if (hkdf(psk, 32, hello, PSK_SALT_LEN, "embeng-psk-v1 proof-c", kproof) != 0)
        return -1;
    int ok = proof_check(kproof, "embeng-psk-v1", hello + PSK_SALT_LEN);
    memset(kproof, 0, sizeof kproof);
    return ok;
}
void dnstt_psk_pkt_free(dnstt_psk_pkt *st) {
    if (!st) return;
    if (st->send_cs) noise_cipherstate_free(st->send_cs);
    if (st->recv_cs) noise_cipherstate_free(st->recv_cs);
    pthread_mutex_destroy(&st->mu);
    memset(st, 0, sizeof *st);
    free(st);
}
