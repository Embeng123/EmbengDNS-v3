/* Tes unit jalur datagram murni v2 (modul fondasi dnstt_dgram):
 * framing round-trip, AEAD + tamper, KDF, peta peer, reassembly,
 * size helper, namespace query "d0", dan kunci datagram PSK
 * (handshake client<->server lewat pipa dalam memori — sandbox
 * memblokir semua UDP). */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdint.h>
#include <unistd.h>
#include <pthread.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include "../src/dnstt_dgram.h"
#include "../src/dnstt_dns.h"
#include "../src/dnstt_psk.h"

static int fails = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { printf("GAGAL: " __VA_ARGS__); printf("\n"); fails++; } \
} while (0)
static int section_fails = 0;
#define SECTION_START() do { section_fails = fails; } while (0)
#define SECTION_END(name) printf("%s: %s\n", name, fails == section_fails ? "OK" : "ADA YANG GAGAL")

static void fixed_rng(uint8_t *buf, size_t n) { for (size_t i = 0; i < n; i++) buf[i] = (uint8_t)(0xA0 + i); }
static const char *DOMAIN = "t.example.com";
static const uint8_t KEY[32] = {
    0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,
    0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f };
static const uint8_t KEY2[32] = {
    0xff,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,
    0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f };

/* ================= framing + AEAD ================= */
static void test_framing_aead(void) {
    SECTION_START();
    printf("== framing + AEAD ==\n");
    dnstt_dgram_cipher *up = dnstt_dgram_cipher_new(KEY, 0);
    dnstt_dgram_cipher *down = dnstt_dgram_cipher_new(KEY, 1);
    dnstt_dgram_cipher *wrong_key = dnstt_dgram_cipher_new(KEY2, 0);
    CHECK(up && down && wrong_key, "cipher_new");
    CHECK(dnstt_dgram_cipher_new(KEY, 2) == NULL, "cipher_new dir tidak valid lolos");
    CHECK(dnstt_dgram_cipher_new(NULL, 0) == NULL, "cipher_new key NULL lolos");
    static uint8_t plain[DNSTT_DGRAM_MAX_PLAINTEXT + 1];
    static uint8_t frag[DNSTT_DGRAM_HDR_LEN + DNSTT_DGRAM_MAX_PLAINTEXT + DNSTT_DGRAM_TAG_LEN];
    static uint8_t frag2[sizeof frag];
    static uint8_t dec[DNSTT_DGRAM_MAX_PLAINTEXT];
    for (size_t i = 0; i < sizeof plain; i++) plain[i] = (uint8_t)(i * 13 + 5);
    uint8_t ip[4] = { 8, 8, 8, 8 };
    const size_t lens[5] = { 0, 1, 45, 4096, DNSTT_DGRAM_MAX_PLAINTEXT };
    for (int k = 0; k < 5; k++) {
        long n = dnstt_dgram_encrypt(up, 0x11223344, 2, 5, ip, 5353, 18081, plain, lens[k], frag, sizeof frag);
        CHECK(n == (long)(19 + lens[k] + 16), "encrypt len %zu -> %ld", lens[k], n);
        CHECK(frag[0] == 'D' && frag[1] == 'G', "magic DG len %zu", lens[k]);
        uint32_t id; uint8_t fi, ft; uint8_t pip[4]; uint16_t pp, ap; size_t total;
        CHECK(dnstt_dgram_parse_header(frag, (size_t)n, &id, &fi, &ft, pip, &pp, &ap, &total) == 0,
              "parse_header len %zu", lens[k]);
        CHECK(id == 0x11223344 && fi == 2 && ft == 5 && memcmp(pip, ip, 4) == 0 && pp == 5353 && ap == 18081 &&
              total == (size_t)n, "parse_header isi len %zu", lens[k]);
        CHECK(dnstt_dgram_is_poll(frag, (size_t)n) == 0, "is_poll salah positif len %zu", lens[k]);
        long d = dnstt_dgram_decrypt(up, frag, (size_t)n, &id, &fi, &ft, pip, &pp, &ap, dec, sizeof dec);
        CHECK(d == (long)lens[k], "decrypt len %zu -> %ld", lens[k], d);
        CHECK(d == (long)lens[k] && memcmp(dec, plain, lens[k]) == 0, "decrypt isi len %zu", lens[k]);
        CHECK(id == 0x11223344 && fi == 2 && ft == 5, "decrypt field len %zu", lens[k]);
        /* deterministik: encrypt ulang dengan nonce sama -> byte identik */
        long n2 = dnstt_dgram_encrypt(up, 0x11223344, 2, 5, ip, 5353, 18081, plain, lens[k], frag2, sizeof frag2);
        CHECK(n2 == n && memcmp(frag, frag2, (size_t)n) == 0, "encrypt deterministik len %zu", lens[k]);
    }
    /* oversize + cap kurang + frag_idx tidak valid */
    CHECK(dnstt_dgram_encrypt(up, 1, 0, 1, ip, 53, 18081, plain, DNSTT_DGRAM_MAX_PLAINTEXT + 1, frag, sizeof frag) == -1,
          "encrypt > maks tidak ditolak");
    CHECK(dnstt_dgram_encrypt(up, 1, 0, 1, ip, 53, 18081, plain, 10, frag, 19 + 10 + 16 - 1) == -1,
          "encrypt cap kurang tidak ditolak");
    CHECK(dnstt_dgram_encrypt(up, 1, 2, 2, ip, 53, 18081, plain, 10, frag, sizeof frag) == -1,
          "encrypt frag_idx >= frag_total tidak ditolak");
    CHECK(dnstt_dgram_encrypt(up, 1, 0, 1, ip, 53, 18081, plain, 10, frag, sizeof frag) == 19 + 10 + 16,
          "encrypt frag tunggal ok");
    /* --- tamper: semua harus ditolak --- */
    long n = dnstt_dgram_encrypt(up, 0xAABBCCDD, 1, 3, ip, 53, 18081, plain, 100, frag, sizeof frag);
    CHECK(n == 19 + 100 + 16, "encrypt tamper setup");
    uint8_t t[256];
    memcpy(t, frag, (size_t)n);
    t[0] ^= 0x01; /* magic salah */
    CHECK(dnstt_dgram_parse_header(t, (size_t)n, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == -1,
          "parse_header magic salah lolos");
    CHECK(dnstt_dgram_decrypt(up, t, (size_t)n, NULL, NULL, NULL, NULL, NULL, NULL, dec, sizeof dec) == -1,
          "decrypt magic salah lolos");
    memcpy(t, frag, (size_t)n);
    t[2] ^= 0x01; /* total_len salah */
    CHECK(dnstt_dgram_decrypt(up, t, (size_t)n, NULL, NULL, NULL, NULL, NULL, NULL, dec, sizeof dec) == -1,
          "decrypt total_len salah lolos");
    memcpy(t, frag, (size_t)n);
    t[20] ^= 0x01; /* 1 bit ciphertext */
    CHECK(dnstt_dgram_decrypt(up, t, (size_t)n, NULL, NULL, NULL, NULL, NULL, NULL, dec, sizeof dec) == -1,
          "decrypt ciphertext 1 bit rusak lolos");
    memcpy(t, frag, (size_t)n);
    t[(size_t)n - 1] ^= 0x01; /* 1 bit tag */
    CHECK(dnstt_dgram_decrypt(up, t, (size_t)n, NULL, NULL, NULL, NULL, NULL, NULL, dec, sizeof dec) == -1,
          "decrypt tag 1 bit rusak lolos");
    memcpy(t, frag, (size_t)n);
    t[14] ^= 0x01; /* 1 bit header (AAD: peer_port) */
    CHECK(dnstt_dgram_decrypt(up, t, (size_t)n, NULL, NULL, NULL, NULL, NULL, NULL, dec, sizeof dec) == -1,
          "decrypt header 1 bit rusak lolos");
    memcpy(t, frag, (size_t)n);
    t[4] ^= 0x01; /* 1 bit dgram_id (AAD + nonce) */
    CHECK(dnstt_dgram_decrypt(up, t, (size_t)n, NULL, NULL, NULL, NULL, NULL, NULL, dec, sizeof dec) == -1,
          "decrypt dgram_id 1 bit rusak lolos");
    /* terpotong */
    CHECK(dnstt_dgram_decrypt(up, frag, (size_t)n - 1, NULL, NULL, NULL, NULL, NULL, NULL, dec, sizeof dec) == -1,
          "decrypt fragmen terpotong lolos");
    CHECK(dnstt_dgram_parse_header(frag, (size_t)n - 1, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == -1,
          "parse_header fragmen terpotong lolos");
    /* arah salah (nonce beda) + kunci salah */
    CHECK(dnstt_dgram_decrypt(down, frag, (size_t)n, NULL, NULL, NULL, NULL, NULL, NULL, dec, sizeof dec) == -1,
          "decrypt arah salah lolos");
    CHECK(dnstt_dgram_decrypt(wrong_key, frag, (size_t)n, NULL, NULL, NULL, NULL, NULL, NULL, dec, sizeof dec) == -1,
          "decrypt kunci salah lolos");
    /* cap plaintext_out kurang */
    CHECK(dnstt_dgram_decrypt(up, frag, (size_t)n, NULL, NULL, NULL, NULL, NULL, NULL, dec, 50) == -1,
          "decrypt cap plaintext kurang lolos");
    /* --- poll --- */
    long pn = dnstt_dgram_build_poll(up, frag, sizeof frag);
    CHECK(pn == 35, "build_poll -> %ld", pn);
    CHECK(dnstt_dgram_is_poll(frag, (size_t)pn) == 1, "poll tidak dikenali");
    uint32_t pid; uint8_t pfi, pft;
    CHECK(dnstt_dgram_parse_header(frag, (size_t)pn, &pid, &pfi, &pft, NULL, NULL, NULL, NULL) == 0 &&
          pid == 0 && pfi == 0 && pft == 0, "poll header");
    long pd = dnstt_dgram_decrypt(up, frag, (size_t)pn, NULL, NULL, NULL, NULL, NULL, NULL, dec, sizeof dec);
    CHECK(pd == 0, "decrypt poll -> %ld", pd);
    CHECK(dnstt_dgram_decrypt(down, frag, (size_t)pn, NULL, NULL, NULL, NULL, NULL, NULL, dec, sizeof dec) == -1,
          "decrypt poll arah salah lolos");
    CHECK(dnstt_dgram_build_poll(up, frag, 34) == -1, "build_poll cap 34 lolos");
    dnstt_dgram_cipher_free(up);
    dnstt_dgram_cipher_free(down);
    dnstt_dgram_cipher_free(wrong_key);
    SECTION_END("framing + AEAD");
}

/* ================= KDF ================= */
static void test_kdf(void) {
    SECTION_START();
    printf("== KDF ==\n");
    uint8_t h1[32], h2[32], k1[32], k1b[32], k2[32];
    for (int i = 0; i < 32; i++) { h1[i] = (uint8_t)i; h2[i] = (uint8_t)i; }
    h2[31] ^= 0x01;
    dnstt_dgram_derive_key(h1, k1);
    dnstt_dgram_derive_key(h1, k1b);
    dnstt_dgram_derive_key(h2, k2);
    CHECK(memcmp(k1, k1b, 32) == 0, "KDF tidak deterministik");
    CHECK(memcmp(k1, k2, 32) != 0, "KDF hash beda -> kunci sama");
    CHECK(memcmp(k1, h1, 32) != 0, "KDF kunci == hash (tidak diturunkan?)");
    static const uint8_t zero[32] = {0};
    CHECK(memcmp(k1, zero, 32) != 0, "KDF kunci nol semua");
    SECTION_END("KDF");
}

/* ================= peta peer ================= */
static struct sockaddr_in mk_sender(const char *ip, uint16_t port) {
    struct sockaddr_in s;
    memset(&s, 0, sizeof s);
    s.sin_family = AF_INET;
    s.sin_port = htons(port);
    inet_pton(AF_INET, ip, &s.sin_addr);
    return s;
}

static void test_peer_map(void) {
    SECTION_START();
    printf("== peta peer ==\n");
    dnstt_dgram_peer_map m;
    dnstt_dgram_peer_map_init(&m);
    struct sockaddr_in s1 = mk_sender("127.0.0.1", 50001);
    struct sockaddr_in s2 = mk_sender("127.0.0.1", 50002);
    struct sockaddr_in out;
    uint8_t ip[4] = { 8, 8, 8, 8 };
    uint8_t ip2[4] = { 1, 1, 1, 1 };
    dnstt_dgram_peer_map_put(&m, ip, 53, 18081, &s1, 1000);
    dnstt_dgram_peer_map_put(&m, ip2, 5353, 18082, &s2, 1000);
    CHECK(dnstt_dgram_peer_map_get(&m, ip, 53, 18081, &out) == 0 && out.sin_port == s1.sin_port,
          "peta get 8.8.8.8:53");
    CHECK(dnstt_dgram_peer_map_get(&m, ip2, 5353, 18082, &out) == 0 && out.sin_port == s2.sin_port,
          "peta get 1.1.1.1:5353");
    CHECK(dnstt_dgram_peer_map_get(&m, ip, 53, 18082, &out) == -1, "peta get app_port lain lolos");
    CHECK(dnstt_dgram_peer_map_get(&m, ip, 5353, 18081, &out) == -1, "peta get port lain lolos");
    /* update pengirim yang sama (last-wins) */
    dnstt_dgram_peer_map_put(&m, ip, 53, 18081, &s2, 2000);
    CHECK(dnstt_dgram_peer_map_get(&m, ip, 53, 18081, &out) == 0 && out.sin_port == s2.sin_port,
          "peta update pengirim");
    CHECK(dnstt_dgram_peer_map_live_count(&m, 2000) == 2, "live_count 2");
    CHECK(dnstt_dgram_peer_map_live_count(&m, 1000 + 30000) == 1, "live_count umur 30 dtk (1 entri pas 30 dtk, 1 masih hidup)");
    CHECK(dnstt_dgram_peer_map_live_count(&m, 1000 + 29999) == 2, "live_count umur 29999 ms");
    /* expire 60 dtk: sweep di 59999 ms masih ada, di 60000 ms hilang */
    dnstt_dgram_peer_map_sweep(&m, 1000 + 59999);
    CHECK(dnstt_dgram_peer_map_get(&m, ip2, 5353, 18082, &out) == 0, "peta expire terlalu cepat (59999)");
    dnstt_dgram_peer_map_sweep(&m, 1000 + 60000);
    CHECK(dnstt_dgram_peer_map_get(&m, ip2, 5353, 18082, &out) == -1, "peta tidak expire di 60000 ms");
    CHECK(dnstt_dgram_peer_map_get(&m, ip, 53, 18081, &out) == 0, "peta entri baru ikut expire");
    /* penuh: timpa yang last_seen paling lama */
    dnstt_dgram_peer_map_init(&m);
    for (int i = 0; i < DNSTT_DGRAM_PEER_MAP_SIZE; i++) {
        uint8_t tip[4] = { 10, 0, (uint8_t)(i >> 8), (uint8_t)i };
        dnstt_dgram_peer_map_put(&m, tip, 1000 + (uint16_t)i, 18081, &s1, 1000 + (uint32_t)i * 1000);
    }
    uint8_t tip_old[4] = { 10, 0, 0, 0 };
    uint8_t tip_new[4] = { 10, 9, 9, 9 };
    /* now harus sesudah last_seen semua entri (maks 1000+255*1000 =
     * 256000): bila now lebih kecil, umur (now-last_seen) meluber
     * uint32 dan korban eviksi jadi entri yang salah. */
    dnstt_dgram_peer_map_put(&m, tip_new, 9999, 18081, &s2, 300000);
    CHECK(dnstt_dgram_peer_map_get(&m, tip_old, 1000, 18081, &out) == -1,
          "peta penuh: entri tertua tidak tertimpa");
    CHECK(dnstt_dgram_peer_map_get(&m, tip_new, 9999, 18081, &out) == 0 && out.sin_port == s2.sin_port,
          "peta penuh: entri baru tidak masuk");
    int found = 0;
    for (int i = 1; i < DNSTT_DGRAM_PEER_MAP_SIZE; i++) {
        uint8_t tip[4] = { 10, 0, (uint8_t)(i >> 8), (uint8_t)i };
        if (dnstt_dgram_peer_map_get(&m, tip, 1000 + (uint16_t)i, 18081, &out) == 0) found++;
    }
    CHECK(found == DNSTT_DGRAM_PEER_MAP_SIZE - 1, "peta penuh: %d entri lama tersisa", found);
    /* 256 entri (perbaikan lemot #66): 100 peer hidup bersamaan harus
     * SEMUA tersimpan — di peta 64 lama, 36 entri tertua sudah tertimpa
     * (eviksi membunuh balasan yang sudah sampai). */
    dnstt_dgram_peer_map_init(&m);
    for (int i = 0; i < 100; i++) {
        uint8_t tip[4] = { 10, 1, (uint8_t)(i >> 8), (uint8_t)i };
        dnstt_dgram_peer_map_put(&m, tip, 2000 + (uint16_t)i, 18081, &s1, 1000 + (uint32_t)i);
    }
    int found100 = 0;
    for (int i = 0; i < 100; i++) {
        uint8_t tip[4] = { 10, 1, (uint8_t)(i >> 8), (uint8_t)i };
        if (dnstt_dgram_peer_map_get(&m, tip, 2000 + (uint16_t)i, 18081, &out) == 0) found100++;
    }
    CHECK(found100 == 100, "peta 100 peer: hanya %d tersisa (harus 100)", found100);
    SECTION_END("peta peer");
}

/* ================= reassembly ================= */
static void test_reasm(void) {
    SECTION_START();
    printf("== reassembly ==\n");
    dnstt_dgram_reasm *r = dnstt_dgram_reasm_new();
    CHECK(r != NULL, "reasm_new");
    static uint8_t out[DNSTT_DGRAM_MAX_PLAINTEXT];
    static uint8_t data[DNSTT_DGRAM_MAX_PLAINTEXT + 1];
    for (size_t i = 0; i < sizeof data; i++) data[i] = (uint8_t)(i * 3 + 1);
    uint8_t ip[4] = { 9, 9, 9, 9 };
    uint8_t oip[4]; uint16_t opp, oap; size_t olen = 0;
    /* berurutan: 3 fragmen x 100 byte */
    int rc;
    rc = dnstt_dgram_reasm_feed(r, 7, 0, 3, ip, 53, 18081, data, 100, 1000, out, sizeof out, oip, &opp, &oap, &olen);
    CHECK(rc == 0, "reasm berurutan frag0 -> %d", rc);
    rc = dnstt_dgram_reasm_feed(r, 7, 1, 3, ip, 53, 18081, data + 100, 100, 1000, out, sizeof out, oip, &opp, &oap, &olen);
    CHECK(rc == 0, "reasm berurutan frag1 -> %d", rc);
    rc = dnstt_dgram_reasm_feed(r, 7, 2, 3, ip, 53, 18081, data + 200, 100, 1000, out, sizeof out, oip, &opp, &oap, &olen);
    CHECK(rc == 1 && olen == 300 && memcmp(out, data, 300) == 0 &&
          memcmp(oip, ip, 4) == 0 && opp == 53 && oap == 18081,
          "reasm berurutan lengkap (rc=%d len=%zu)", rc, olen);
    /* tidak urut: 2,0,1 */
    rc = dnstt_dgram_reasm_feed(r, 8, 2, 3, ip, 53, 18081, data + 200, 100, 2000, out, sizeof out, oip, &opp, &oap, &olen);
    CHECK(rc == 0, "reasm acak frag2 -> %d", rc);
    rc = dnstt_dgram_reasm_feed(r, 8, 0, 3, ip, 53, 18081, data, 100, 2000, out, sizeof out, oip, &opp, &oap, &olen);
    CHECK(rc == 0, "reasm acak frag0 -> %d", rc);
    rc = dnstt_dgram_reasm_feed(r, 8, 1, 3, ip, 53, 18081, data + 100, 100, 2000, out, sizeof out, oip, &opp, &oap, &olen);
    CHECK(rc == 1 && olen == 300 && memcmp(out, data, 300) == 0, "reasm acak lengkap");
    /* duplikat: frag0 dua kali, lalu frag1 -> lengkap sekali */
    rc = dnstt_dgram_reasm_feed(r, 9, 0, 2, ip, 53, 18081, data, 50, 3000, out, sizeof out, oip, &opp, &oap, &olen);
    CHECK(rc == 0, "reasm duplikat frag0 pertama -> %d", rc);
    rc = dnstt_dgram_reasm_feed(r, 9, 0, 2, ip, 53, 18081, data, 50, 3000, out, sizeof out, oip, &opp, &oap, &olen);
    CHECK(rc == 0, "reasm duplikat frag0 kedua -> %d", rc);
    rc = dnstt_dgram_reasm_feed(r, 9, 1, 2, ip, 53, 18081, data + 50, 50, 3000, out, sizeof out, oip, &opp, &oap, &olen);
    CHECK(rc == 1 && olen == 100 && memcmp(out, data, 100) == 0, "reasm duplikat lengkap");
    /* fragmen tunggal + datagram kosong */
    rc = dnstt_dgram_reasm_feed(r, 10, 0, 1, ip, 53, 18081, data, 0, 4000, out, sizeof out, oip, &opp, &oap, &olen);
    CHECK(rc == 1 && olen == 0, "reasm datagram kosong");
    /* hilang -> expire 5 dtk (perbaikan lemot #66: dulu 1 dtk): frag0+frag1,
     * sweep di +3000 (umur 3000 < 5000, slot BERTAHAN), frag2 melengkapi.
     * Di kode lama (timeout 1 dtk) slot ini sudah dibersihkan sapuan,
     * jadi frag2 memulai slot baru dan tes ini GAGAL — itu buktinya. */
    rc = dnstt_dgram_reasm_feed(r, 11, 0, 3, ip, 53, 18081, data, 100, 5000, out, sizeof out, oip, &opp, &oap, &olen);
    CHECK(rc == 0, "reasm tahan-5dtk frag0 -> %d", rc);
    rc = dnstt_dgram_reasm_feed(r, 11, 1, 3, ip, 53, 18081, data + 100, 100, 5000, out, sizeof out, oip, &opp, &oap, &olen);
    CHECK(rc == 0, "reasm tahan-5dtk frag1 -> %d", rc);
    dnstt_dgram_reasm_sweep(r, 5000 + 3000);
    rc = dnstt_dgram_reasm_feed(r, 11, 2, 3, ip, 53, 18081, data + 200, 100, 8000, out, sizeof out, oip, &opp, &oap, &olen);
    CHECK(rc == 1 && olen == 300 && memcmp(out, data, 300) == 0, "reasm tahan 3 dtk harus lengkap");
    /* expire sesudah 5 dtk: frag0+frag1, sweep di +6000 (umur 6000 >
     * 5000), frag2 mulai baru */
    rc = dnstt_dgram_reasm_feed(r, 21, 0, 3, ip, 53, 18081, data, 100, 10000, out, sizeof out, oip, &opp, &oap, &olen);
    CHECK(rc == 0, "reasm expire frag0 -> %d", rc);
    rc = dnstt_dgram_reasm_feed(r, 21, 1, 3, ip, 53, 18081, data + 100, 100, 10000, out, sizeof out, oip, &opp, &oap, &olen);
    CHECK(rc == 0, "reasm expire frag1 -> %d", rc);
    int swept = dnstt_dgram_reasm_sweep(r, 10000 + 6000);
    CHECK(swept == 1, "sweep harus membersihkan 1 slot, dapat %d", swept);
    rc = dnstt_dgram_reasm_feed(r, 21, 2, 3, ip, 53, 18081, data + 200, 100, 16000, out, sizeof out, oip, &opp, &oap, &olen);
    CHECK(rc == 0, "reasm expire frag2 sesudah sweep -> %d (harus 0, bukan 1)", rc);
    rc = dnstt_dgram_reasm_feed(r, 21, 0, 3, ip, 53, 18081, data, 100, 16000, out, sizeof out, oip, &opp, &oap, &olen);
    CHECK(rc == 0, "reasm expire frag0 baru -> %d", rc);
    rc = dnstt_dgram_reasm_feed(r, 21, 1, 3, ip, 53, 18081, data + 100, 100, 16000, out, sizeof out, oip, &opp, &oap, &olen);
    CHECK(rc == 1 && olen == 300 && memcmp(out, data, 300) == 0, "reasm expire lengkap sesudah isi ulang");
    /* belum expire di bawah 5 dtk: frag0, sweep di +500 (umur 500
     * < 5000, slot bertahan), frag1 melengkapi */
    rc = dnstt_dgram_reasm_feed(r, 16, 0, 2, ip, 53, 18081, data, 100, 7000, out, sizeof out, oip, &opp, &oap, &olen);
    CHECK(rc == 0, "reasm tahan frag0 -> %d", rc);
    dnstt_dgram_reasm_sweep(r, 7000 + 500);
    rc = dnstt_dgram_reasm_feed(r, 16, 1, 2, ip, 53, 18081, data + 100, 100, 7500, out, sizeof out, oip, &opp, &oap, &olen);
    CHECK(rc == 1 && olen == 200 && memcmp(out, data, 200) == 0, "reasm tahan lengkap (umur 500 ms)");
    /* poll tidak masuk reassembly */
    rc = dnstt_dgram_reasm_feed(r, 0, 0, 0, ip, 53, 18081, data, 0, 12000, out, sizeof out, oip, &opp, &oap, &olen);
    CHECK(rc == -1, "reasm poll -> %d", rc);
    /* frag_idx >= frag_total + frag_total tidak konsisten */
    rc = dnstt_dgram_reasm_feed(r, 12, 3, 3, ip, 53, 18081, data, 10, 13000, out, sizeof out, oip, &opp, &oap, &olen);
    CHECK(rc == -1, "reasm frag_idx >= total -> %d", rc);
    rc = dnstt_dgram_reasm_feed(r, 13, 0, 3, ip, 53, 18081, data, 10, 13000, out, sizeof out, oip, &opp, &oap, &olen);
    CHECK(rc == 0, "reasm inkonsisten frag0 -> %d", rc);
    rc = dnstt_dgram_reasm_feed(r, 13, 1, 2, ip, 53, 18081, data, 10, 13000, out, sizeof out, oip, &opp, &oap, &olen);
    CHECK(rc == -1, "reasm frag_total tidak konsisten -> %d", rc);
    /* oversize: total > 16384 dibuang utuh */
    rc = dnstt_dgram_reasm_feed(r, 14, 0, 2, ip, 53, 18081, data, DNSTT_DGRAM_MAX_PLAINTEXT, 14000, out, sizeof out, oip, &opp, &oap, &olen);
    CHECK(rc == 0, "reasm oversize frag0 -> %d", rc);
    rc = dnstt_dgram_reasm_feed(r, 14, 1, 2, ip, 53, 18081, data, 1, 14000, out, sizeof out, oip, &opp, &oap, &olen);
    CHECK(rc == -1, "reasm oversize total -> %d", rc);
    /* cap out_datagram kurang */
    rc = dnstt_dgram_reasm_feed(r, 15, 0, 1, ip, 53, 18081, data, 100, 15000, out, 50, oip, &opp, &oap, &olen);
    CHECK(rc == -1, "reasm cap kurang -> %d", rc);
    /* maks DNSTT_DGRAM_REASM_MAX reassembly berjalan (perbaikan lemot
     * #66: 128, dulu 32): isi semuanya, yang berikut ditolak. Di kode
     * lama (32 slot) pengisian ke-33 sudah ditolak, jadi tes ini GAGAL
     * di sana — itu buktinya. */
    for (int i = 0; i < DNSTT_DGRAM_REASM_MAX; i++) {
        rc = dnstt_dgram_reasm_feed(r, 100 + (uint32_t)i, 0, 2, ip, 53, 18081, data, 10, 16000, out, sizeof out, oip, &opp, &oap, &olen);
        CHECK(rc == 0, "reasm isi slot %d -> %d", i, rc);
    }
    rc = dnstt_dgram_reasm_feed(r, 999, 0, 2, ip, 53, 18081, data, 10, 16000, out, sizeof out, oip, &opp, &oap, &olen);
    CHECK(rc == -1, "reasm slot ke-%d ditolak -> %d", DNSTT_DGRAM_REASM_MAX + 1, rc);
    dnstt_dgram_reasm_free(r);
    SECTION_END("reassembly");
}

/* ================= penghitung buangan reassembly (diagnosa #66) ================= */
static void test_reasm_drops(void) {
    SECTION_START();
    printf("== penghitung buangan reassembly ==\n");
    dnstt_dgram_reasm *r = dnstt_dgram_reasm_new();
    CHECK(r != NULL, "reasm_new (drops)");
    static uint8_t out[DNSTT_DGRAM_MAX_PLAINTEXT];
    static uint8_t data[DNSTT_DGRAM_MAX_PLAINTEXT + 1];
    for (size_t i = 0; i < sizeof data; i++) data[i] = (uint8_t)i;
    uint8_t ip[4] = { 8, 8, 8, 8 };
    uint8_t oip[4]; uint16_t opp = 0, oap = 0; size_t olen = 0;
    uint64_t expired = 0, noslot = 0, inconsistent = 0, other = 0;
    int rc;
    dnstt_dgram_reasm_drop_stats(r, &expired, &noslot, &inconsistent, &other);
    CHECK(expired == 0 && noslot == 0 && inconsistent == 0 && other == 0,
          "counter awal bukan 0 (%llu/%llu/%llu/%llu)",
          (unsigned long long)expired, (unsigned long long)noslot,
          (unsigned long long)inconsistent, (unsigned long long)other);
    /* poll + frag_idx salah -> lain */
    rc = dnstt_dgram_reasm_feed(r, 0, 0, 0, ip, 53, 18081, data, 0, 1000, out, sizeof out, oip, &opp, &oap, &olen);
    CHECK(rc == -1, "drop poll -> %d", rc);
    rc = dnstt_dgram_reasm_feed(r, 1, 3, 3, ip, 53, 18081, data, 10, 1000, out, sizeof out, oip, &opp, &oap, &olen);
    CHECK(rc == -1, "drop frag_idx >= total -> %d", rc);
    /* frag_total tidak konsisten -> tidak-konsisten */
    rc = dnstt_dgram_reasm_feed(r, 2, 0, 3, ip, 53, 18081, data, 10, 1000, out, sizeof out, oip, &opp, &oap, &olen);
    CHECK(rc == 0, "drop inkonsisten frag0 -> %d", rc);
    rc = dnstt_dgram_reasm_feed(r, 2, 1, 2, ip, 53, 18081, data, 10, 1000, out, sizeof out, oip, &opp, &oap, &olen);
    CHECK(rc == -1, "drop inkonsisten frag1 -> %d", rc);
    /* oversize total > 16384 -> lain */
    rc = dnstt_dgram_reasm_feed(r, 3, 0, 2, ip, 53, 18081, data, DNSTT_DGRAM_MAX_PLAINTEXT, 1000, out, sizeof out, oip, &opp, &oap, &olen);
    CHECK(rc == 0, "drop oversize frag0 -> %d", rc);
    rc = dnstt_dgram_reasm_feed(r, 3, 1, 2, ip, 53, 18081, data, 1, 1000, out, sizeof out, oip, &opp, &oap, &olen);
    CHECK(rc == -1, "drop oversize total -> %d", rc);
    /* isi semua slot, satu lagi -> slot-penuh */
    for (int i = 0; i < DNSTT_DGRAM_REASM_MAX; i++) {
        rc = dnstt_dgram_reasm_feed(r, 100 + (uint32_t)i, 0, 2, ip, 53, 18081, data, 10, 20000, out, sizeof out, oip, &opp, &oap, &olen);
        CHECK(rc == 0, "drop isi slot %d -> %d", i, rc);
    }
    rc = dnstt_dgram_reasm_feed(r, 999, 0, 2, ip, 53, 18081, data, 10, 20000, out, sizeof out, oip, &opp, &oap, &olen);
    CHECK(rc == -1, "drop slot penuh -> %d", rc);
    /* sapuan di +6000 membersihkan semua slot yang terisi */
    int swept = dnstt_dgram_reasm_sweep(r, 20000 + 6000);
    CHECK(swept == DNSTT_DGRAM_REASM_MAX, "sweep harus membersihkan %d slot, dapat %d",
          DNSTT_DGRAM_REASM_MAX, swept);
    dnstt_dgram_reasm_drop_stats(r, &expired, &noslot, &inconsistent, &other);
    CHECK(expired == (uint64_t)DNSTT_DGRAM_REASM_MAX, "counter kedaluwarsa %llu, harus %d",
          (unsigned long long)expired, DNSTT_DGRAM_REASM_MAX);
    CHECK(noslot == 1, "counter slot-penuh %llu, harus 1", (unsigned long long)noslot);
    CHECK(inconsistent == 1, "counter tidak-konsisten %llu, harus 1", (unsigned long long)inconsistent);
    CHECK(other == 3, "counter lain %llu, harus 3 (poll + frag_idx + oversize)",
          (unsigned long long)other);
    dnstt_dgram_reasm_free(r);
    SECTION_END("penghitung buangan reassembly");
}

/* ================= size helper ================= */
static void test_sizes(void) {
    SECTION_START();
    printf("== size helper ==\n");
    CHECK(dnstt_dgram_max_plaintext_up(80) == 45, "up MTU 80 -> %zu", dnstt_dgram_max_plaintext_up(80));
    CHECK(dnstt_dgram_max_plaintext_up(35) == 0, "up MTU 35 -> %zu", dnstt_dgram_max_plaintext_up(35));
    CHECK(dnstt_dgram_max_plaintext_up(36) == 1, "up MTU 36 -> %zu", dnstt_dgram_max_plaintext_up(36));
    CHECK(dnstt_dgram_max_plaintext_up(0) == 0, "up MTU 0 -> %zu", dnstt_dgram_max_plaintext_up(0));
    CHECK(dnstt_dgram_max_plaintext_up(-5) == 0, "up MTU negatif -> %zu", dnstt_dgram_max_plaintext_up(-5));
    size_t down_txt = dnstt_dgram_max_plaintext_down(DNSTT_MODE_TXT);
    size_t down_aaaa = dnstt_dgram_max_plaintext_down(DNSTT_MODE_AAAA);
    size_t down_a = dnstt_dgram_max_plaintext_down(DNSTT_MODE_A);
    size_t down_null = dnstt_dgram_max_plaintext_down(DNSTT_MODE_NULL);
    printf("down: TXT=%zu AAAA=%zu A=%zu NULL=%zu (kapasitas@512: TXT=%d AAAA=%d A=%d NULL=%d)\n",
           down_txt, down_aaaa, down_a, down_null,
           dnstt_server_mode_capacity(DNSTT_MODE_TXT, 512),
           dnstt_server_mode_capacity(DNSTT_MODE_AAAA, 512),
           dnstt_server_mode_capacity(DNSTT_MODE_A, 512),
           dnstt_server_mode_capacity(DNSTT_MODE_NULL, 512));
    CHECK(down_txt > 0 && down_txt <= DNSTT_DGRAM_MAX_PLAINTEXT, "down TXT %zu", down_txt);
    CHECK(down_aaaa > 0 && down_aaaa <= DNSTT_DGRAM_MAX_PLAINTEXT, "down AAAA %zu", down_aaaa);
    CHECK(down_a > 0, "down A %zu", down_a);
    CHECK(down_null > 0, "down NULL %zu", down_null);
    /* tidak pernah melebihi budget: down + 35 <= kapasitas - (framed?2:0) */
    CHECK(down_txt + 35 <= (size_t)(dnstt_server_mode_capacity(DNSTT_MODE_TXT, 512) - 2),
          "down TXT melebihi budget");
    CHECK(down_aaaa + 35 <= (size_t)(dnstt_server_mode_capacity(DNSTT_MODE_AAAA, 512) - 2),
          "down AAAA melebihi budget");
    CHECK(down_null + 35 <= (size_t)(dnstt_server_mode_capacity(DNSTT_MODE_NULL, 512) - 2),
          "down NULL melebihi budget");
    CHECK(dnstt_dgram_max_plaintext_down(DNSTT_MODE_AUTO) == 0, "down AUTO harus 0");
    /* Budget mengikuti EDNS aktual (TURN 2026-12-12): balasan
     * 300 byte muat SATU fragmen di AAAA pada EDNS 1232 maupun 4096,
     * diplafon 512, dan lantai 512 berperilaku seperti dulu. */
    size_t aaaa_512 = dnstt_dgram_max_plaintext_down_limit(DNSTT_MODE_AAAA, 512);
    size_t aaaa_1232 = dnstt_dgram_max_plaintext_down_limit(DNSTT_MODE_AAAA, 1232);
    size_t aaaa_4096 = dnstt_dgram_max_plaintext_down_limit(DNSTT_MODE_AAAA, 4096);
    printf("down AAAA per EDNS: 512=%zu 1232=%zu 4096=%zu\n",
           aaaa_512, aaaa_1232, aaaa_4096);
    CHECK(aaaa_512 == down_aaaa, "down AAAA@512 %zu != lantai lama %zu", aaaa_512, down_aaaa);
    CHECK(aaaa_1232 >= 300, "down AAAA@1232 %zu: balasan TURN 300 byte harus 1 fragmen", aaaa_1232);
    CHECK(aaaa_4096 == DNSTT_DGRAM_DOWN_FRAG_CAP,
          "down AAAA@4096 %zu harus plafon %d", aaaa_4096, DNSTT_DGRAM_DOWN_FRAG_CAP);
    CHECK(dnstt_dgram_max_plaintext_down_limit(DNSTT_MODE_NULL, 4096) ==
          DNSTT_DGRAM_DOWN_FRAG_CAP, "down NULL@4096 harus plafon");
    CHECK(dnstt_dgram_max_plaintext_down_limit(DNSTT_MODE_AAAA, 99999) == aaaa_4096,
          "limit >4096 harus dijepit");
    CHECK(dnstt_dgram_max_plaintext_down_limit(DNSTT_MODE_AAAA, 100) == aaaa_512,
          "limit <512 harus dijepit ke lantai");
    CHECK(dnstt_dgram_max_plaintext_down_limit(DNSTT_MODE_AUTO, 4096) == 0,
          "down-limit AUTO harus 0");
    /* Clamp A/AAAA send_record: EDNS 1472 diukur sebagai 1400,
     * fragmen tidak boleh cost 222 > budget 207 (2026-12-16). */
    CHECK(dnstt_dgram_max_plaintext_down_limit(DNSTT_MODE_A, 1472) ==
          dnstt_dgram_max_plaintext_down_limit(DNSTT_MODE_A, 1400),
          "down A@1472 harus sama dengan @1400 (clamp)");
    CHECK(dnstt_dgram_max_plaintext_down_limit(DNSTT_MODE_AAAA, 1472) ==
          dnstt_dgram_max_plaintext_down_limit(DNSTT_MODE_AAAA, 1400),
          "down AAAA@1472 harus sama dengan @1400 (clamp)");
    /* Satu fragmen penuh tidak pernah melebihi budget respons pada
     * EDNS yang sama (framed: +2 prefix, +35 header/tag). */
    CHECK(aaaa_1232 + 37 <= (size_t)dnstt_server_mode_capacity(DNSTT_MODE_AAAA, 1232),
          "fragmen AAAA@1232 melebihi budget respons");
    CHECK(aaaa_4096 + 37 <= (size_t)dnstt_server_mode_capacity(DNSTT_MODE_AAAA, 4096),
          "fragmen AAAA@4096 melebihi budget respons");
    SECTION_END("size helper");
}

/* ================= namespace query "d0" ================= */
static void test_dns_dgram(void) {
    SECTION_START();
    printf("== namespace query d0 ==\n");
    dnstt_client_id cid = { {1, 2, 3, 4, 5, 6, 7, 8} };
    uint8_t pkt[10];
    for (size_t i = 0; i < sizeof pkt; i++) pkt[i] = (uint8_t)(i * 7 + 1);
    char qname[DNSTT_QNAME_MAX];
    int q = dnstt_encode_qname_dgram(&cid, pkt, sizeof pkt, DOMAIN, fixed_rng, qname, sizeof qname);
    CHECK(q > 0, "encode_qname_dgram");
    printf("qname dgram: %s\n", qname);
    CHECK(strstr(qname, ".d0.") != NULL, "qname dgram tanpa label .d0.");
    CHECK(strstr(qname, ".d0.t.example.com") != NULL, "qname dgram tidak berakhir .d0.<domain>");
    /* qname normal tidak boleh mengandung d0 */
    char qn2[DNSTT_QNAME_MAX];
    int q2 = dnstt_encode_qname(&cid, pkt, sizeof pkt, DOMAIN, fixed_rng, qn2, sizeof qn2);
    CHECK(q2 > 0 && strstr(qn2, ".d0.") == NULL, "qname normal mengandung .d0.");
    /* round-trip: wire -> parse server */
    uint8_t wire[4096];
    int wlen = dnstt_build_query_wire_typed(0x1234, qname, 16, wire, sizeof wire);
    CHECK(wlen > 0, "build query wire dgram");
    dnstt_query_info qi;
    int pr = dnstt_server_parse_query(wire, (size_t)wlen, DOMAIN, 1232, 0, &qi);
    CHECK(pr == 0 && qi.rcode == 0, "parse query dgram rcode %d (pr=%d)", qi.rcode, pr);
    CHECK(qi.is_dgram == 1, "parse query dgram is_dgram=%d", qi.is_dgram);
    CHECK(qi.payload_len >= 8 && memcmp(qi.payload, cid.id, 8) == 0, "parse dgram ClientID");
    CHECK(qi.payload_len >= sizeof pkt &&
          memcmp(qi.payload + qi.payload_len - sizeof pkt, pkt, sizeof pkt) == 0,
          "parse dgram payload paket utuh (len=%zu)", qi.payload_len);
    /* domain_wire_off tetap menunjuk suffix domain (bukan label d0) */
    CHECK(qi.domain_wire_off > 0 && qi.question[qi.domain_wire_off] == 1 &&
          qi.question[qi.domain_wire_off + 1] == 't',
          "parse dgram domain_wire_off tidak menunjuk domain");
    /* query normal: is_dgram harus 0, payload sama */
    wlen = dnstt_build_query_wire_typed(0x1234, qn2, 16, wire, sizeof wire);
    CHECK(wlen > 0, "build query wire normal");
    pr = dnstt_server_parse_query(wire, (size_t)wlen, DOMAIN, 1232, 0, &qi);
    CHECK(pr == 0 && qi.rcode == 0 && qi.is_dgram == 0, "parse query normal is_dgram=%d", qi.is_dgram);
    CHECK(qi.payload_len >= sizeof pkt &&
          memcmp(qi.payload + qi.payload_len - sizeof pkt, pkt, sizeof pkt) == 0,
          "parse normal payload paket utuh");
    /* marker case-insensitive: "D0" besar tetap dikenali */
    char qname_up[DNSTT_QNAME_MAX];
    strcpy(qname_up, qname);
    char *d0 = strstr(qname_up, ".d0.");
    CHECK(d0 != NULL, "cari .d0. untuk tes huruf besar");
    if (d0) { d0[1] = 'D'; d0[2] = '0'; }
    wlen = dnstt_build_query_wire_typed(0x1234, qname_up, 16, wire, sizeof wire);
    CHECK(wlen > 0, "build query wire D0 besar");
    pr = dnstt_server_parse_query(wire, (size_t)wlen, DOMAIN, 1232, 0, &qi);
    CHECK(pr == 0 && qi.rcode == 0 && qi.is_dgram == 1, "parse query D0 besar is_dgram=%d", qi.is_dgram);
    CHECK(qi.payload_len >= sizeof pkt &&
          memcmp(qi.payload + qi.payload_len - sizeof pkt, pkt, sizeof pkt) == 0,
          "parse D0 besar payload paket utuh");
    /* poll datagram (packet kosong) */
    q = dnstt_encode_qname_dgram(&cid, NULL, 0, DOMAIN, fixed_rng, qname, sizeof qname);
    CHECK(q > 0, "encode_qname_dgram poll");
    CHECK(strstr(qname, ".d0.") != NULL, "qname dgram poll tanpa .d0.");
    wlen = dnstt_build_query_wire_typed(0x1234, qname, 16, wire, sizeof wire);
    pr = dnstt_server_parse_query(wire, (size_t)wlen, DOMAIN, 1232, 0, &qi);
    CHECK(pr == 0 && qi.rcode == 0 && qi.is_dgram == 1, "parse query dgram poll is_dgram=%d", qi.is_dgram);
    /* oversize tetap ditolak (batas sama: DNSTT_MAX_PACKET 223) */
    uint8_t big[224];
    memset(big, 0xAA, sizeof big);
    CHECK(dnstt_encode_qname_dgram(&cid, big, sizeof big, DOMAIN, fixed_rng, qname, sizeof qname) == -1,
          "encode_qname_dgram > 223 byte lolos");
    SECTION_END("namespace query d0");
}

/* ================= kunci datagram PSK ================= */
struct fd_ctx { int rfd, wfd; };
static int fd_write_all(void *ctx, const uint8_t *buf, size_t len) {
    struct fd_ctx *f = ctx;
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(f->wfd, buf + off, len - off);
        if (w <= 0) return -1;
        off += (size_t)w;
    }
    return 0;
}
static int fd_read_exact(void *ctx, uint8_t *buf, size_t len) {
    struct fd_ctx *f = ctx;
    size_t off = 0;
    while (off < len) {
        ssize_t r = read(f->rfd, buf + off, len - off);
        if (r <= 0) return -1;
        off += (size_t)r;
    }
    return 0;
}
struct srv_arg { struct fd_ctx io; uint8_t priv[32]; int rc; uint8_t key[32]; int got; };
static void *server_thread(void *arg) {
    struct srv_arg *a = arg;
    dnstt_io io = { &a->io, fd_write_all, fd_read_exact };
    dnstt_psk *n = dnstt_psk_server_new(&io, a->priv);
    if (!n) { a->rc = -1; return NULL; }
    a->got = dnstt_psk_dgram_key(n, a->key);
    /* transport tetap jalan sesudah KDF: baca 4 byte dari client */
    uint8_t buf[4];
    a->rc = dnstt_psk_read(n, buf, sizeof buf) == 0 && memcmp(buf, "ping", 4) == 0 ? 0 : -2;
    dnstt_psk_free(n);
    return NULL;
}

static void test_psk_dgram_key(void) {
    SECTION_START();
    printf("== kunci datagram PSK ==\n");
    uint8_t priv[32], pub[32];
    /* kunci tes yang sama dengan test_psk_unit (pasangan Go DNSTT) */
    const char *privhex = "9ef2d8d8a76a79f4c13cd8600ebfe91f9c351daa79363743d3407c2237011262";
    for (int i = 0; i < 32; i++) {
        unsigned int v;
        sscanf(privhex + 2 * i, "%2x", &v);
        priv[i] = (uint8_t)v;
    }
    memcpy(pub, priv, 32); /* PSK: kunci sama dua sisi, tidak ada pubkey */
    int c2s[2], s2c[2];
    CHECK(pipe(c2s) == 0 && pipe(s2c) == 0, "pipe");
    struct srv_arg sa;
    memset(&sa, 0, sizeof sa);
    memcpy(sa.priv, priv, 32);
    sa.io.rfd = c2s[0]; sa.io.wfd = s2c[1];
    pthread_t th;
    CHECK(pthread_create(&th, NULL, server_thread, &sa) == 0, "buat thread server");
    struct fd_ctx cio = { s2c[0], c2s[1] };
    dnstt_io cio_io = { &cio, fd_write_all, fd_read_exact };
    dnstt_psk *cli = dnstt_psk_client_new(&cio_io, pub);
    CHECK(cli != NULL, "handshake client PSK");
    uint8_t ckey[32];
    int crc = cli ? dnstt_psk_dgram_key(cli, ckey) : -1;
    CHECK(crc == 0, "dgram_key client rc=%d", crc);
    if (cli) {
        CHECK(dnstt_psk_write(cli, (const uint8_t *)"ping", 4) == 0, "tulis transport sesudah KDF");
        dnstt_psk_free(cli);
    }
    pthread_join(th, NULL);
    CHECK(sa.rc == 0, "handshake server + baca transport (rc=%d)", sa.rc);
    CHECK(sa.got == 0, "dgram_key server rc=%d", sa.got);
    if (crc == 0 && sa.got == 0)
        CHECK(memcmp(ckey, sa.key, 32) == 0, "kunci datagram client != server");
    /* kunci nol / belum handshake: dgram_key harus gagal */
    uint8_t tmp[32];
    CHECK(dnstt_psk_dgram_key(NULL, tmp) == -1, "dgram_key NULL lolos");
    close(c2s[0]); close(c2s[1]); close(s2c[0]); close(s2c[1]);
    SECTION_END("kunci datagram PSK");
}

int main(void) {
    test_framing_aead();
    test_kdf();
    test_peer_map();
    test_reasm();
    test_reasm_drops();
    test_sizes();
    test_dns_dgram();
    test_psk_dgram_key();
    if (fails) { printf("TES DGRAM: %d GAGAL\n", fails); return 1; }
    printf("SEMUA TES DGRAM LULUS\n");
    return 0;
}
