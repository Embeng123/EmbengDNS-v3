/* Test Tahap 7: decoder downstream multi-mode (A/NS/CNAME/SOA) memakai
 * response DNS sintetis yang dibangun persis seperti server modif
 * seharusnya menjawab. Ini menguji implementasi KITA terhadap
 * pemahaman protokol saat ini — bukan interop dengan server HC asli. */
#include <stdio.h>
#include <string.h>
#include "dnstt_dns.h"
#include "base32.h"

static int failures = 0;
#define CHECK(cond, msg) do { if (cond) printf("  OK  %s\n", msg); else { printf("  GAGAL %s\n", msg); failures++; } } while (0)

static uint8_t wire[4096];
static size_t wo;
static void w8(uint8_t v) { wire[wo++] = v; }
static void w16(uint16_t v) { w8(v >> 8); w8(v & 255); }
static void wname(const char *dotted) {
    const char *p = dotted;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t l = dot ? (size_t)(dot - p) : strlen(p);
        w8((uint8_t)l); memcpy(wire + wo, p, l); wo += l;
        if (!dot) break;
        p = dot + 1;
    }
    w8(0);
}
static void header(int an, uint16_t qtype) {
    wo = 0;
    w16(0x1234); w8(0x81); w8(0x80);       /* QR+RD, RA, RCODE 0 */
    w16(1); w16((uint16_t)an); w16(0); w16(0);
    wname("x.t.example.com");              /* offset 12; domain mulai offset 14 */
    w16(qtype); w16(1);
}
static void w32(uint32_t v) { w8(v >> 24); w8(v >> 16); w8(v >> 8); w8(v & 255); }

/* kumpulkan paket hasil decode */
static char got[8][256]; static int ngot;
static void collect(const uint8_t *pkt, size_t n, void *ctx) {
    (void)ctx; if (ngot < 8 && n < 256) { memcpy(got[ngot], pkt, n); got[ngot][n] = 0; ngot++; }
}
static int extract_and_decode(dnstt_mode mode, const char *domain) {
    uint8_t payload[4096];
    int plen = dnstt_extract_downstream(wire, wo, domain, mode, payload, sizeof payload);
    if (plen < 0) return -1;
    ngot = 0;
    return dnstt_decode_downstream_mode(payload, (size_t)plen, mode, collect, NULL);
}

static void test_a_mode(void) {
    printf("Mode 1 (A, potongan bernomor ala Tomato):\n");
    header(4, 1);
    /* stream: {00 02 'a' 'b'} {00 02 'c' 'd'} = 8 byte.
     * Potongan 3 byte: [0]=00 02 61, [1]=62 00 02, [2]=63 64 00(bantal).
     * Record dikirim acak + ada duplikat seq 1: client harus menyusun
     * ulang menurut nomor dan membuang duplikat. */
    const uint8_t recs[4][4] = {
        {2, 'c', 'd', 0}, {0, 0, 2, 'a'}, {1, 'b', 0, 2}, {1, 'b', 0, 2},
    };
    for (int i = 0; i < 4; i++) {
        w8(0xC0); w8(0x0C); w16(1); w16(1); w32(60); w16(4);
        memcpy(wire + wo, recs[i], 4); wo += 4;
    }
    int rc = extract_and_decode(DNSTT_MODE_A, "t.example.com");
    CHECK(rc == 2 && ngot == 2 && !strcmp(got[0], "ab") && !strcmp(got[1], "cd"), "2 paket dari potongan acak + duplikat");
}

static void test_aaaa_mode(void) {
    printf("Mode 28 (AAAA asli, potongan bernomor):\n");
    header(2, 28);
    /* stream 20 byte: {00 08 '0'..'7'} {00 08 'a'..'h'}.
     * Potongan 15 byte: [0]=15 byte pertama, [1]=5 byte + bantalan nol.
     * Dikirim terbalik (seq 1 dulu). */
    uint8_t stream[20] = { 0, 8, '0', '1', '2', '3', '4', '5', '6', '7',
                            0, 8, 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h' };
    uint8_t r0[16] = {0}, r1[16] = {1};
    memcpy(r0 + 1, stream, 15);
    memcpy(r1 + 1, stream + 15, 5);
    const uint8_t *recs[2] = { r1, r0 };
    for (int i = 0; i < 2; i++) {
        w8(0xC0); w8(0x0C); w16(28); w16(1); w32(60); w16(16);
        memcpy(wire + wo, recs[i], 16); wo += 16;
    }
    int rc = extract_and_decode(DNSTT_MODE_AAAA, "t.example.com");
    CHECK(rc == 2 && ngot == 2 && !strcmp(got[0], "01234567") && !strcmp(got[1], "abcdefgh"), "2 paket dari potongan AAAA terbalik");
}

static void test_aaaa_dns64(void) {
    printf("Mode 28 (AAAA, sintesis DNS64 dibongkar jadi A):\n");
    header(2, 28);
    /* stream {00 02 'x' 'y'}: potongan A [0]=00 02 78, [1]=79 00 00.
     * Operator NAT64 mensintesis AAAA: prefix 0064:ff9b::/96 + 4 byte. */
    static const uint8_t pre[12] = {0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0};
    uint8_t r0[16], r1[16];
    memcpy(r0, pre, 12); r0[12] = 0; r0[13] = 0; r0[14] = 2; r0[15] = 'x';
    memcpy(r1, pre, 12); r1[12] = 1; r1[13] = 'y'; r1[14] = 0; r1[15] = 0;
    const uint8_t *recs[2] = { r0, r1 };
    for (int i = 0; i < 2; i++) {
        w8(0xC0); w8(0x0C); w16(28); w16(1); w32(60); w16(16);
        memcpy(wire + wo, recs[i], 16); wo += 16;
    }
    int rc = extract_and_decode(DNSTT_MODE_AAAA, "t.example.com");
    CHECK(rc == 1 && ngot == 1 && !strcmp(got[0], "xy"), "1 paket 'xy' dari AAAA DNS64");
}

static void test_null_mode(void) {
    printf("Mode 10 (NULL, byte mentah):\n");
    uint8_t stream[8] = { 0, 2, 'n', 'u', 0, 2, 'l', 'l' };
    header(1, 10);
    w8(0xC0); w8(0x0C); w16(10); w16(1); w32(60); w16(8);
    memcpy(wire + wo, stream, 8); wo += 8;
    int rc = extract_and_decode(DNSTT_MODE_NULL, "t.example.com");
    CHECK(rc == 2 && ngot == 2 && !strcmp(got[0], "nu") && !strcmp(got[1], "ll"), "2 paket dari RDATA NULL mentah");
}

static void test_dnskey_mode(void) {
    printf("Mode 48 (DNSKEY, header 4 byte + byte mentah):\n");
    uint8_t stream[8] = { 0, 2, 'd', 'k', 0, 2, 'e', 'y' };
    header(1, 48);
    w8(0xC0); w8(0x0C); w16(48); w16(1); w32(60); w16(12);
    for (int i = 0; i < 4; i++) w8(0);
    memcpy(wire + wo, stream, 8); wo += 8;
    int rc = extract_and_decode(DNSTT_MODE_DNSKEY, "t.example.com");
    CHECK(rc == 2 && ngot == 2 && !strcmp(got[0], "dk") && !strcmp(got[1], "ey"), "2 paket dari DNSKEY");
}

static void test_svcb_https_mode(void) {
    printf("Mode 64/65 (SVCB/HTTPS, priority + nama base32):\n");
    for (int m = 0; m < 4; m++) {
        uint16_t qt = m == 0 ? 64 : 65;
        dnstt_mode mode = m == 0 ? DNSTT_MODE_SVCB : DNSTT_MODE_HTTPS;
        uint8_t stream[4] = { 0, 2, 's', 'v' };
        char enc[64]; base32_encode(stream, 4, enc, sizeof enc);
        header(1, qt);
        w8(0xC0); w8(0x0C); w16(qt); w16(1); w32(60);
        size_t rdlen_at = wo; w16(0);
        size_t start = wo;
        w8(0); w8(0);   /* priority 0 */
        w8((uint8_t)strlen(enc)); memcpy(wire + wo, enc, strlen(enc)); wo += strlen(enc);
        w8(0xC0); w8(0x0E);
        wire[rdlen_at] = 0; wire[rdlen_at+1] = (uint8_t)(wo - start);
        int rc = extract_and_decode(mode, "t.example.com");
        CHECK(rc == 1 && ngot == 1 && !strcmp(got[0], "sv"), m == 0 ? "paket 'sv' dari SVCB lama" : "paket 'sv' dari HTTPS lama");
    }
    /* Bentuk ringan baru: priority 1, TargetName ".", ech mentah,
     * dengan SvcParam asing sebelum dan sesudah ech. */
    uint8_t stream[5] = { 0, 3, 0, 255, 1 };
    header(1, 65);
    w8(0xC0); w8(0x0C); w16(65); w16(1); w32(60);
    size_t rdlen_at = wo; w16(0); size_t start = wo;
    w16(1); w8(0);
    w16(1); w16(2); w8(0x03); w8(0x04);          /* alpn asing */
    w16(5); w16(5); memcpy(wire + wo, stream, 5); wo += 5;
    w16(6); w16(1); w8(0x7f);                    /* ipv4hint asing */
    wire[rdlen_at] = 0; wire[rdlen_at+1] = (uint8_t)(wo - start);
    uint8_t payload[64];
    int plen = dnstt_extract_downstream(wire, wo, "t.example.com", DNSTT_MODE_HTTPS, payload, sizeof payload);
    CHECK(plen == 5 && memcmp(payload, stream, 5) == 0, "HTTPS ech mentah + SvcParam asing");
    /* ech kosong = 0 byte */
    header(1, 65);
    w8(0xC0); w8(0x0C); w16(65); w16(1); w32(60); w16(7);
    w16(1); w8(0); w16(5); w16(0);
    CHECK(dnstt_extract_downstream(wire, wo, "t.example.com", DNSTT_MODE_HTTPS, payload, sizeof payload) == 0,
          "HTTPS ech kosong = 0 byte");
    /* SvcParam terpotong ditolak */
    header(1, 65);
    w8(0xC0); w8(0x0C); w16(65); w16(1); w32(60); w16(9);
    w16(1); w8(0); w16(5); w16(5); w8(1); w8(2);
    CHECK(dnstt_extract_downstream(wire, wo, "t.example.com", DNSTT_MODE_HTTPS, payload, sizeof payload) < 0,
          "HTTPS SvcParam terpotong ditolak");
}

static void test_openpgpkey_mode(void) {
    printf("Mode 61 (OPENPGPKEY, byte mentah):\n");
    uint8_t stream[8] = { 0, 2, 'p', 'g', 0, 2, 'p', 'k' };
    header(1, 61);
    w8(0xC0); w8(0x0C); w16(61); w16(1); w32(60); w16(8);
    memcpy(wire + wo, stream, 8); wo += 8;
    int rc = extract_and_decode(DNSTT_MODE_OPENPGPKEY, "t.example.com");
    CHECK(rc == 2 && ngot == 2 && !strcmp(got[0], "pg") && !strcmp(got[1], "pk"),
          "2 paket dari OPENPGPKEY mentah");
}

static void test_ns_mode(void) {
    printf("Mode 2 (NS, TANPA framing):\n");
    const char *data = "HELLO-NS!";
    char enc[64]; base32_encode((const uint8_t *)data, strlen(data), enc, sizeof enc);
    header(1, 2);
    w8(0xC0); w8(0x0C); w16(2); w16(1); w32(60);
    size_t rdlen_at = wo; w16(0);          /* diisi belakangan */
    size_t start = wo;
    w8((uint8_t)strlen(enc)); memcpy(wire + wo, enc, strlen(enc)); wo += strlen(enc);
    w8(0xC0); w8(0x0E);                    /* suffix = pointer ke domain (offset 14) */
    wire[rdlen_at] = 0; wire[rdlen_at+1] = (uint8_t)(wo - start);
    int rc = extract_and_decode(DNSTT_MODE_NS, "t.example.com");
    CHECK(rc == 1 && ngot == 1 && !strcmp(got[0], data), "1 potongan mentah utuh dari nama NS");
}

static void test_cname_mode(void) {
    printf("Mode 5 (CNAME, framed setelah base32):\n");
    uint8_t stream[4] = { 0, 2, 'x', 'y' };
    char enc[64]; base32_encode(stream, 4, enc, sizeof enc);
    header(1, 5);
    w8(0xC0); w8(0x0C); w16(5); w16(1); w32(60);
    size_t rdlen_at = wo; w16(0);
    size_t start = wo;
    w8((uint8_t)strlen(enc)); memcpy(wire + wo, enc, strlen(enc)); wo += strlen(enc);
    w8(0xC0); w8(0x0E);
    wire[rdlen_at] = 0; wire[rdlen_at+1] = (uint8_t)(wo - start);
    int rc = extract_and_decode(DNSTT_MODE_CNAME, "t.example.com");
    CHECK(rc == 1 && ngot == 1 && !strcmp(got[0], "xy"), "paket 'xy' dari nama CNAME");
}

static void test_soa_mode(void) {
    printf("Mode 6 (SOA, MNAME+RNAME):\n");
    uint8_t s1[4] = { 0, 2, 's', 'o' }, s2[4] = { 0, 2, 'o', 'k' };
    char e1[64], e2[64];
    base32_encode(s1, 4, e1, sizeof e1); base32_encode(s2, 4, e2, sizeof e2);
    header(1, 6);
    w8(0xC0); w8(0x0C); w16(6); w16(1); w32(60);
    size_t rdlen_at = wo; w16(0);
    size_t start = wo;
    w8((uint8_t)strlen(e1)); memcpy(wire + wo, e1, strlen(e1)); wo += strlen(e1);
    w8(0xC0); w8(0x0E);
    w8((uint8_t)strlen(e2)); memcpy(wire + wo, e2, strlen(e2)); wo += strlen(e2);
    w8(0xC0); w8(0x0E);
    for (int i = 0; i < 5; i++) w32(0);    /* serial, refresh, retry, expire, minimum */
    wire[rdlen_at] = 0; wire[rdlen_at+1] = (uint8_t)(wo - start);
    int rc = extract_and_decode(DNSTT_MODE_SOA, "t.example.com");
    CHECK(rc == 2 && ngot == 2 && !strcmp(got[0], "so") && !strcmp(got[1], "ok"), "2 paket dari MNAME+RNAME");
}

static void test_uri_mode(void) {
    printf("Mode 256 (URI, target https://x/<base32>):\n");
    uint8_t stream[4] = { 0, 2, 'u', 'r' };
    char enc[64]; base32_encode(stream, 4, enc, sizeof enc);
    /* resolver mengubah kasus skema/host/path: tetap terdekode */
    for (char *c = enc; *c; c++) if (*c >= 'a' && *c <= 'z') *c -= 32;
    header(1, 256);
    w8(0xC0); w8(0x0C); w16(256); w16(1); w32(60);
    size_t rdlen_at = wo; w16(0); size_t start = wo;
    w16(10); w16(1);                     /* priority + weight */
    const char *pre = "HTTPS://X/";
    memcpy(wire + wo, pre, strlen(pre)); wo += strlen(pre);
    memcpy(wire + wo, enc, strlen(enc)); wo += strlen(enc);
    wire[rdlen_at] = 0; wire[rdlen_at+1] = (uint8_t)(wo - start);
    int rc = extract_and_decode(DNSTT_MODE_URI, "t.example.com");
    CHECK(rc == 1 && ngot == 1 && !strcmp(got[0], "ur"), "paket 'ur' dari URI (kasus diubah resolver)");
    /* target bukan bentuk baru dan bukan bentuk lama: ditolak */
    header(1, 256);
    w8(0xC0); w8(0x0C); w16(256); w16(1); w32(60); w16(4 + 11);
    w16(10); w16(1); memcpy(wire + wo, "ftp://x/abc", 11); wo += 11;
    CHECK(extract_and_decode(DNSTT_MODE_URI, "t.example.com") < 0, "target URI asing ditolak");
    /* bentuk lama server belum diperbarui (mentah) tetap diterima */
    header(1, 256);
    w8(0xC0); w8(0x0C); w16(256); w16(1); w32(60); w16(8);
    for (int i = 0; i < 4; i++) w8(0);
    memcpy(wire + wo, stream, 4); wo += 4;
    rc = extract_and_decode(DNSTT_MODE_URI, "t.example.com");
    CHECK(rc == 1 && ngot == 1 && !strcmp(got[0], "ur"), "paket 'ur' dari URI bentuk lama");
    /* bentuk raw baru 0/0: target biner apa adanya */
    uint8_t raw[5] = { 0, 3, 0, 255, 1 };
    header(1, 256);
    w8(0xC0); w8(0x0C); w16(256); w16(1); w32(60); w16(9);
    w16(0); w16(0); memcpy(wire + wo, raw, 5); wo += 5;
    uint8_t payload[64];
    int plen = dnstt_extract_downstream(wire, wo, "t.example.com", DNSTT_MODE_URI, payload, sizeof payload);
    CHECK(plen == 5 && memcmp(payload, raw, 5) == 0, "URI raw biner");
    header(1, 256);
    w8(0xC0); w8(0x0C); w16(256); w16(1); w32(60); w16(4);
    w16(0); w16(0);
    CHECK(dnstt_extract_downstream(wire, wo, "t.example.com", DNSTT_MODE_URI, payload, sizeof payload) == 0,
          "URI raw kosong = 0 byte");
}

static void test_caa_mode(void) {
    printf("Mode 257 (CAA, value issue <label base32>.x):\n");
    uint8_t stream[4] = { 0, 2, 'c', 'a' };
    char enc[64]; base32_encode(stream, 4, enc, sizeof enc);
    for (char *c = enc; *c; c++) if (*c >= 'a' && *c <= 'z') *c -= 32;
    header(1, 257);
    w8(0xC0); w8(0x0C); w16(257); w16(1); w32(60);
    size_t rdlen_at = wo; w16(0); size_t start = wo;
    w8(0); w8(5); memcpy(wire + wo, "ISSUE", 5); wo += 5;   /* flags + tag */
    memcpy(wire + wo, enc, strlen(enc)); wo += strlen(enc);
    memcpy(wire + wo, ".X", 2); wo += 2;
    wire[rdlen_at] = 0; wire[rdlen_at+1] = (uint8_t)(wo - start);
    int rc = extract_and_decode(DNSTT_MODE_CAA, "t.example.com");
    CHECK(rc == 1 && ngot == 1 && !strcmp(got[0], "ca"), "paket 'ca' dari CAA (kasus diubah resolver)");
    /* value kosong sah ";" = tidak ada data */
    header(1, 257);
    w8(0xC0); w8(0x0C); w16(257); w16(1); w32(60); w16(8);
    w8(0); w8(5); memcpy(wire + wo, "issue", 5); wo += 5; w8(';');
    uint8_t payload[64];
    CHECK(dnstt_extract_downstream(wire, wo, "t.example.com", DNSTT_MODE_CAA, payload, sizeof payload) == 0,
          "value CAA ';' = 0 byte");
    /* value bentuk domain tapi label rusak: ditolak, bukan ditebak */
    header(1, 257);
    w8(0xC0); w8(0x0C); w16(257); w16(1); w32(60); w16(7 + 8);
    w8(0); w8(5); memcpy(wire + wo, "issue", 5); wo += 5;
    memcpy(wire + wo, "ab..cd.x", 8); wo += 8;
    CHECK(extract_and_decode(DNSTT_MODE_CAA, "t.example.com") < 0, "value CAA label kosong ditolak");
    /* bentuk lama server belum diperbarui (mentah) tetap diterima */
    header(1, 257);
    w8(0xC0); w8(0x0C); w16(257); w16(1); w32(60); w16(11);
    w8(0); w8(5); memcpy(wire + wo, "issue", 5); wo += 5;
    memcpy(wire + wo, stream, 4); wo += 4;
    rc = extract_and_decode(DNSTT_MODE_CAA, "t.example.com");
    CHECK(rc == 1 && ngot == 1 && !strcmp(got[0], "ca"), "paket 'ca' dari CAA bentuk lama");
    /* bentuk raw baru tag "i": value biner apa adanya */
    uint8_t raw[5] = { 0, 3, 0, 255, 1 };
    header(1, 257);
    w8(0xC0); w8(0x0C); w16(257); w16(1); w32(60); w16(8);
    w8(0); w8(1); w8('i'); memcpy(wire + wo, raw, 5); wo += 5;
    int plen = dnstt_extract_downstream(wire, wo, "t.example.com", DNSTT_MODE_CAA, payload, sizeof payload);
    CHECK(plen == 5 && memcmp(payload, raw, 5) == 0, "CAA raw tag i biner");
    header(1, 257);
    w8(0xC0); w8(0x0C); w16(257); w16(1); w32(60); w16(3);
    w8(0); w8(1); w8('i');
    CHECK(dnstt_extract_downstream(wire, wo, "t.example.com", DNSTT_MODE_CAA, payload, sizeof payload) == 0,
          "CAA raw kosong = 0 byte");
}

static void test_mx_mode(void) {
    printf("Mode 15 (MX, preference + nama base32):\n");
    uint8_t stream[4] = { 0, 2, 'm', 'x' };
    char enc[64]; base32_encode(stream, 4, enc, sizeof enc);
    header(1, 15);
    w8(0xC0); w8(0x0C); w16(15); w16(1); w32(60);
    size_t rdlen_at = wo; w16(0);
    size_t start = wo;
    w8(0); w8(0);   /* preference 0 */
    w8((uint8_t)strlen(enc)); memcpy(wire + wo, enc, strlen(enc)); wo += strlen(enc);
    w8(0xC0); w8(0x0E);
    wire[rdlen_at] = 0; wire[rdlen_at+1] = (uint8_t)(wo - start);
    int rc = extract_and_decode(DNSTT_MODE_MX, "t.example.com");
    CHECK(rc == 1 && ngot == 1 && !strcmp(got[0], "mx"), "paket 'mx' dari MX");
}

static void test_ptr_mode(void) {
    printf("Mode 12 (PTR, nama base32):\n");
    uint8_t stream[4] = { 0, 2, 'p', 't' };
    char enc[64]; base32_encode(stream, 4, enc, sizeof enc);
    header(1, 12);
    w8(0xC0); w8(0x0C); w16(12); w16(1); w32(60);
    size_t rdlen_at = wo; w16(0);
    size_t start = wo;
    w8((uint8_t)strlen(enc)); memcpy(wire + wo, enc, strlen(enc)); wo += strlen(enc);
    w8(0xC0); w8(0x0E);
    wire[rdlen_at] = 0; wire[rdlen_at+1] = (uint8_t)(wo - start);
    int rc = extract_and_decode(DNSTT_MODE_PTR, "t.example.com");
    CHECK(rc == 1 && ngot == 1 && !strcmp(got[0], "pt"), "paket 'pt' dari PTR");
}

static void test_spf_mode(void) {
    printf("Mode 99 (SPF, character-string ala TXT):\n");
    /* stream {00 02 's' 'p'} {00 02 'f' '!'} dipecah dua character-string
     * (3 + 5 byte) supaya batas string tidak sejajar batas paket:
     * client menggabungkan string dulu, baru deframing. */
    uint8_t stream[8] = { 0, 2, 's', 'p', 0, 2, 'f', '!' };
    header(1, 99);
    w8(0xC0); w8(0x0C); w16(99); w16(1); w32(60); w16(2 + 8);
    w8(3); memcpy(wire + wo, stream, 3); wo += 3;
    w8(5); memcpy(wire + wo, stream + 3, 5); wo += 5;
    int rc = extract_and_decode(DNSTT_MODE_SPF, "t.example.com");
    CHECK(rc == 2 && ngot == 2 && !strcmp(got[0], "sp") && !strcmp(got[1], "f!"), "2 paket dari character-string SPF");
    /* string kosong = tidak ada data (jawaban polling kosong server) */
    header(1, 99);
    w8(0xC0); w8(0x0C); w16(99); w16(1); w32(60); w16(1); w8(0);
    uint8_t payload[64];
    CHECK(dnstt_extract_downstream(wire, wo, "t.example.com", DNSTT_MODE_SPF, payload, sizeof payload) == 0,
          "character-string SPF kosong = 0 byte");
    /* panjang string melampaui RDATA: rusak, ditolak (bukan ditebak) */
    header(1, 99);
    w8(0xC0); w8(0x0C); w16(99); w16(1); w32(60); w16(4);
    w8(9); memcpy(wire + wo, "abc", 3); wo += 3;
    CHECK(extract_and_decode(DNSTT_MODE_SPF, "t.example.com") < 0, "panjang character-string SPF rusak ditolak");
    /* kapasitas + MTU SPF sama persis TXT di semua batas EDNS */
    int cap_ok = 1;
    const int limits[3] = { 512, 1232, 4096 };
    for (int i = 0; i < 3; i++)
        if (dnstt_server_mode_capacity(DNSTT_MODE_SPF, limits[i]) !=
            dnstt_server_mode_capacity(DNSTT_MODE_TXT, limits[i])) cap_ok = 0;
    CHECK(cap_ok, "kapasitas SPF = TXT (512/1232/4096)");
    printf("  kapasitas SPF/TXT @4096 = %d byte, @1232 = %d byte\n",
           dnstt_server_mode_capacity(DNSTT_MODE_SPF, 4096),
           dnstt_server_mode_capacity(DNSTT_MODE_SPF, 1232));
    CHECK(dnstt_server_mode_mtu(DNSTT_MODE_SPF, 1232, 4096) ==
          dnstt_server_mode_mtu(DNSTT_MODE_TXT, 1232, 4096), "MTU SPF = TXT");
    /* parse nama/nomor mode */
    dnstt_mode m;
    CHECK(dnstt_mode_parse("spf", &m) == 0 && m == DNSTT_MODE_SPF, "parse 'spf'");
    CHECK(dnstt_mode_parse("99", &m) == 0 && m == DNSTT_MODE_SPF, "parse '99'");
    CHECK(dnstt_mode_qtype(DNSTT_MODE_SPF) == 99, "qtype SPF = 99");
    /* AAAA tidak boleh bergeser jadi A di pemetaan mana pun
     * (lapangan 2026-12-16: log HP mode=aaaa, jurnal server
     * mode=a — pemetaan kode harus terbukti bersih). */
    /* Peringkat qtype raw @1232 (perintah Daniel 2026-12-16):
     * NULL 938 > CERT 933 > HTTPS=SVCB 931, semua jauh di atas
     * NAPTR 562. Angka tabel luar 1115/1110 adalah sebelum
     * overhead question/RR; ini kapasitas bersih worst-qname. */
    CHECK(dnstt_server_mode_capacity(DNSTT_MODE_NULL, 1232) == 938 &&
          dnstt_server_mode_capacity(DNSTT_MODE_CERT, 1232) == 933 &&
          dnstt_server_mode_capacity(DNSTT_MODE_HTTPS, 1232) == 931 &&
          dnstt_server_mode_capacity(DNSTT_MODE_SVCB, 1232) == 931,
          "kapasitas NULL/CERT/HTTPS/SVCB @1232 = 938/933/931/931");
    CHECK(dnstt_mode_parse("null", &m) == 0 && m == DNSTT_MODE_NULL &&
          dnstt_mode_parse("cert", &m) == 0 && m == DNSTT_MODE_CERT &&
          dnstt_mode_parse("svcb", &m) == 0 && m == DNSTT_MODE_SVCB,
          "parse null/cert/svcb");
    CHECK(dnstt_mode_qtype(DNSTT_MODE_NULL) == 10 &&
          dnstt_mode_qtype(DNSTT_MODE_CERT) == 37 &&
          dnstt_mode_qtype(DNSTT_MODE_SVCB) == 64 &&
          dnstt_mode_qtype(DNSTT_MODE_HTTPS) == 65,
          "qtype NULL/CERT/SVCB/HTTPS = 10/37/64/65");
    CHECK(dnstt_mode_parse("aaaa", &m) == 0 && m == DNSTT_MODE_AAAA, "parse 'aaaa'");
    CHECK(dnstt_mode_qtype(DNSTT_MODE_AAAA) == 28, "qtype AAAA = 28");
    CHECK(dnstt_mode_from_qtype(28, &m) == 0 && m == DNSTT_MODE_AAAA, "qtype 28 -> AAAA");
    CHECK(strcmp(dnstt_mode_name(DNSTT_MODE_AAAA), "aaaa") == 0, "nama AAAA");
    CHECK(dnstt_mode_parse("a", &m) == 0 && m == DNSTT_MODE_A &&
          dnstt_mode_qtype(m) == 1, "parse/qtype A = 1");
}

static void test_minfo_mode(void) {
    printf("Mode 14 (MINFO, dua nama):\n");
    uint8_t s1[4] = { 0, 2, 'm', 'i' }, s2[4] = { 0, 2, 'n', 'f' };
    char e1[64], e2[64];
    base32_encode(s1, 4, e1, sizeof e1); base32_encode(s2, 4, e2, sizeof e2);
    header(1, 14);
    w8(0xC0); w8(0x0C); w16(14); w16(1); w32(60);
    size_t rdlen_at = wo; w16(0);
    size_t start = wo;
    w8((uint8_t)strlen(e1)); memcpy(wire + wo, e1, strlen(e1)); wo += strlen(e1);
    w8(0xC0); w8(0x0E);
    w8((uint8_t)strlen(e2)); memcpy(wire + wo, e2, strlen(e2)); wo += strlen(e2);
    w8(0xC0); w8(0x0E);
    wire[rdlen_at] = 0; wire[rdlen_at+1] = (uint8_t)(wo - start);
    int rc = extract_and_decode(DNSTT_MODE_MINFO, "t.example.com");
    CHECK(rc == 2 && ngot == 2 && !strcmp(got[0], "mi") && !strcmp(got[1], "nf"), "2 paket dari dua nama MINFO");
}

static void test_srv_mode(void) {
    printf("Mode 33 (SRV, priority+weight+port + nama base32):\n");
    uint8_t stream[4] = { 0, 2, 's', 'r' };
    char enc[64]; base32_encode(stream, 4, enc, sizeof enc);
    header(1, 33);
    w8(0xC0); w8(0x0C); w16(33); w16(1); w32(60);
    size_t rdlen_at = wo; w16(0);
    size_t start = wo;
    for (int i = 0; i < 6; i++) w8(0);   /* priority + weight + port = 0 */
    w8((uint8_t)strlen(enc)); memcpy(wire + wo, enc, strlen(enc)); wo += strlen(enc);
    w8(0xC0); w8(0x0E);
    wire[rdlen_at] = 0; wire[rdlen_at+1] = (uint8_t)(wo - start);
    int rc = extract_and_decode(DNSTT_MODE_SRV, "t.example.com");
    CHECK(rc == 1 && ngot == 1 && !strcmp(got[0], "sr"), "paket 'sr' dari SRV");
}

static void test_px_mode(void) {
    printf("Mode 26 (PX, preference + dua nama):\n");
    uint8_t s1[4] = { 0, 2, 'p', 'x' }, s2[4] = { 0, 2, 'o', 'k' };
    char e1[64], e2[64];
    base32_encode(s1, 4, e1, sizeof e1); base32_encode(s2, 4, e2, sizeof e2);
    header(1, 26);
    w8(0xC0); w8(0x0C); w16(26); w16(1); w32(60);
    size_t rdlen_at = wo; w16(0);
    size_t start = wo;
    w8(0); w8(0);   /* preference 0 */
    w8((uint8_t)strlen(e1)); memcpy(wire + wo, e1, strlen(e1)); wo += strlen(e1);
    w8(0xC0); w8(0x0E);
    w8((uint8_t)strlen(e2)); memcpy(wire + wo, e2, strlen(e2)); wo += strlen(e2);
    w8(0xC0); w8(0x0E);
    wire[rdlen_at] = 0; wire[rdlen_at+1] = (uint8_t)(wo - start);
    int rc = extract_and_decode(DNSTT_MODE_PX, "t.example.com");
    CHECK(rc == 2 && ngot == 2 && !strcmp(got[0], "px") && !strcmp(got[1], "ok"), "2 paket dari PX");
}


static void test_mx_srv_light(void) {
    printf("Mode 15/33 bentuk ringan (tanpa suffix, pref=nomor):\n");
    /* kapasitas harus mengalahkan AAAA 585/2040 */
    CHECK(dnstt_server_mode_capacity(DNSTT_MODE_MX, 1400) > 585 &&
          dnstt_server_mode_capacity(DNSTT_MODE_SRV, 1400) > 585 &&
          dnstt_server_mode_capacity(DNSTT_MODE_PTR, 1400) > 585 &&
          dnstt_server_mode_capacity(DNSTT_MODE_NAPTR, 1400) > 585 &&
          dnstt_server_mode_capacity(DNSTT_MODE_MX, 4096) > 2040 &&
          dnstt_server_mode_capacity(DNSTT_MODE_SRV, 4096) > 2040 &&
          dnstt_server_mode_capacity(DNSTT_MODE_PTR, 4096) > 2040 &&
          dnstt_server_mode_capacity(DNSTT_MODE_NAPTR, 4096) > 2040,
          "kapasitas MX/SRV/PTR/NAPTR > AAAA @1400 dan @4096");
    /* Qname-aware (2026-12-16): question pendek (poll) memberi
     * budget lebih besar dari worst-case, wire tetap <= limit. */
    {
        dnstt_query_info qi; memset(&qi, 0, sizeof qi);
        size_t o = 0;
        const char *labels[4] = { "abc", "ns2", "embeng", "biz" };
        /* nama: abc.ns2.embeng.biz.id */
        const char *all[5] = { "abc", "ns2", "embeng", "biz", "id" };
        (void)labels;
        for (int i = 0; i < 5; i++) {
            size_t l = strlen(all[i]);
            qi.question[o++] = (uint8_t)l;
            memcpy(qi.question + o, all[i], l); o += l;
            if (i == 0) qi.domain_wire_off = o;
        }
        qi.question[o++] = 0;
        qi.qname_wire_len = o;
        qi.question[o++] = 0; qi.question[o++] = 35;
        qi.question[o++] = 0; qi.question[o++] = 1;
        qi.question_len = o; qi.qclass = 1; qi.has_opt = 1;
        int worst = dnstt_server_mode_capacity(DNSTT_MODE_NAPTR, 1232);
        int aware = dnstt_server_mode_capacity_qi(DNSTT_MODE_NAPTR, 1232, &qi);
        static uint8_t big[4096];
        static uint8_t wire[8192];
        int w = dnstt_server_build_response(&qi, DNSTT_MODE_NAPTR,
                                            big, (size_t)aware, wire, sizeof wire);
        printf("  qname-aware NAPTR: aware %d worst %d wire %d\n", aware, worst, w);
        CHECK(aware > worst + 50 && w > 0 && w <= 1232,
              "qname-aware NAPTR poll budget naik, wire <= 1232");
    }
    static uint8_t payload[1000];
    for (int i = 0; i < 1000; i++) payload[i] = (uint8_t)(i * 37 + 11);
    dnstt_mode modes[4] = { DNSTT_MODE_MX, DNSTT_MODE_SRV, DNSTT_MODE_PTR, DNSTT_MODE_NAPTR };
    for (int m = 0; m < 4; m++) {
        dnstt_query_info qi; memset(&qi, 0, sizeof qi);
        /* question: x.t.example.com + qtype/qclass */
        size_t o = 0;
        const char *qn = "x.t.example.com";
        const char *pp = qn;
        while (*pp) { const char *dot = strchr(pp, '.');
            size_t l = dot ? (size_t)(dot - pp) : strlen(pp);
            qi.question[o++] = (uint8_t)l; memcpy(qi.question + o, pp, l); o += l;
            if (!dot) break; pp = dot + 1; }
        qi.question[o++] = 0;
        qi.qname_wire_len = o; qi.domain_wire_off = 2;
        qi.question[o++] = 0; qi.question[o++] = (uint8_t)modes[m];
        qi.question[o++] = 0; qi.question[o++] = 1;
        qi.question_len = o; qi.qclass = 1; qi.has_opt = 1; qi.id = 0x1234;
        static uint8_t w[8192];
        int wl = dnstt_server_build_response(&qi, modes[m], payload, 1000, w, sizeof w);
        static uint8_t out[4096];
        int ol = wl > 0 ? dnstt_extract_downstream(w, (size_t)wl, "t.example.com",
                                                    modes[m], out, sizeof out) : -1;
        CHECK(ol == 1000 && memcmp(out, payload, 1000) == 0,
              m == 0 ? "MX ringan round-trip 1000 byte" :
              m == 1 ? "SRV ringan round-trip 1000 byte" :
              m == 2 ? "PTR ringan round-trip 1000 byte" :
                       "NAPTR ringan round-trip 1000 byte");
        /* randomisasi case 0x20: huruf label dibalik case-nya */
        /* hanya byte label nama yang diacak case-nya resolver;
         * field numerik (pref/weight/port) tidak disentuh */
        {
            size_t p2 = 12 + qi.question_len;
            int an = (w[6] << 8) | w[7];
            for (int i = 0; i < an; i++) {
                size_t rdlen = ((size_t)w[p2 + 10] << 8) | w[p2 + 11];
                size_t q = p2 + 12 + (modes[m] == DNSTT_MODE_MX ? 2 : modes[m] == DNSTT_MODE_SRV ? 6 : 0);
                while (w[q]) { for (int j = 1; j <= w[q]; j++)
                    if (w[q + j] >= 'a' && w[q + j] <= 'z') w[q + j] -= 32;
                    q += 1 + w[q]; }
                p2 += 12 + rdlen;
            }
        }
        if (modes[m] == DNSTT_MODE_NAPTR) continue; /* string mentah: case bukan urusan resolver */
        ol = dnstt_extract_downstream(w, (size_t)wl, "t.example.com",
                                      modes[m], out, sizeof out);
        CHECK(ol == 1000 && memcmp(out, payload, 1000) == 0,
              m == 0 ? "MX selamat case-randomisasi" :
              m == 1 ? "SRV selamat case-randomisasi" :
                       "PTR selamat case-randomisasi");
    }
}

/* Audit wire ketat MX/SRV/PTR/NAPTR (2026-12-16, lapangan by.U:
 * AAAA konek, mode lain tidak, tanpa jejak sesi di server).
 * Resolver ketat (8.8.8.8) bisa membuang jawaban yang melanggar
 * RFC, jadi buktikan encoder bersih: nama di RDATA TANPA pointer
 * kompresi (RFC 2782 untuk SRV Target; sama untuk MX Exchange),
 * label LDH sah <=63, nama <=255 oktet, rdlen persis, TC=0, dan
 * round-trip selamat urutan RR dibalik (resolver mengacak RRset).
 * Hasil audit: encoder bersih — kegagalan lapangan ada di hulu
 * pembentukan sesi (hello tidak sampai), bukan di jawaban. */
static int strict_rdata_name(const uint8_t *w, size_t off, size_t end) {
    size_t o = off; int total = 0;
    for (;;) {
        if (o >= end) return -1;
        uint8_t l = w[o];
        if (l == 0) { total += 1; o++; break; }
        if (l & 0xC0) return -1;              /* pointer/reserved: terlarang */
        if (o + 1 + l > end) return -1;
        for (int i = 0; i < l; i++) {
            uint8_t c = w[o + 1 + i];
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '-')) return -1;
        }
        if (w[o + 1] == '-' || w[o + l] == '-') return -1;
        total += 1 + l; o += 1 + l;
    }
    if (total > 255) return -1;
    return (int)(o - off);
}

static void test_mx_srv_wire_strict(void) {
    printf("Audit wire ketat MX/SRV/PTR/NAPTR:\n");
    static uint8_t payload[4096];
    uint32_t s = 12345;
    for (int i = 0; i < 4096; i++) { s = s * 1664525u + 1013904223u; payload[i] = (uint8_t)(s >> 24); }
    dnstt_mode modes[4] = { DNSTT_MODE_MX, DNSTT_MODE_SRV, DNSTT_MODE_PTR, DNSTT_MODE_NAPTR };
    const char *names[4] = { "MX", "SRV", "PTR", "NAPTR" };
    size_t plens[] = { 0, 1, 4, 5, 100, 156, 160, 161, 312, 640, 1000 };
    int limits[] = { 512, 1232, 1400, 1472, 4096 };
    for (int m = 0; m < 4; m++) {
        int ok = 1;
        for (size_t pi = 0; pi < sizeof plens / sizeof *plens + 5 && ok; pi++) {
            size_t plen = pi < sizeof plens / sizeof *plens
                ? plens[pi]
                : (size_t)dnstt_server_mode_capacity(modes[m], limits[pi - sizeof plens / sizeof *plens]);
            dnstt_query_info qi; memset(&qi, 0, sizeof qi);
            size_t o = 0; int lens[3] = { 63, 63, 40 };
            for (int i = 0; i < 3; i++) { qi.question[o++] = (uint8_t)lens[i]; memset(qi.question + o, 'a' + i, (size_t)lens[i]); o += (size_t)lens[i]; }
            qi.domain_wire_off = o;
            const char *dom = "ns2.embeng.biz.id"; const char *pp = dom;
            while (*pp) { const char *dot = strchr(pp, '.');
                size_t l = dot ? (size_t)(dot - pp) : strlen(pp);
                qi.question[o++] = (uint8_t)l; memcpy(qi.question + o, pp, l); o += l;
                if (!dot) break; pp = dot + 1; }
            qi.question[o++] = 0; qi.qname_wire_len = o;
            uint16_t qt = dnstt_mode_qtype(modes[m]);
            qi.question[o++] = (uint8_t)(qt >> 8); qi.question[o++] = (uint8_t)qt;
            qi.question[o++] = 0; qi.question[o++] = 1;
            qi.question_len = o; qi.qclass = 1; qi.has_opt = 1; qi.id = 0x1234;
            static uint8_t w[16384], w2[16384], out[8192];
            int wl = dnstt_server_build_response(&qi, modes[m], payload, plen, w, sizeof w);
            /* Header persis: QR+AA (server otoritatif delegasi ns2),
             * TC=0 (tidak pernah potong di tengah RDATA; budget
             * kapasitas yang membatasi, bukan truncasi), RCODE 0,
             * QDCOUNT=1, NSCOUNT=0, ARCOUNT=1 (OPT saja). Kasus
             * kapasitas: wire tidak boleh melewati limit EDNS yang
             * diiklankan resolver. */
            if (wl <= 0 || w[0] != 0x12 || w[1] != 0x34 ||
                w[2] != 0x84 || w[3] != 0x00 ||
                w[4] != 0 || w[5] != 1 || w[8] != 0 || w[9] != 0 ||
                w[10] != 0 || w[11] != 1) { ok = 0; break; }
            if (pi >= sizeof plens / sizeof *plens &&
                wl > limits[pi - sizeof plens / sizeof *plens]) { ok = 0; break; }
            int an = (w[6] << 8) | w[7];
            size_t p = 12 + qi.question_len;
            size_t rr_off[64], rr_len[64]; int nrr = 0;
            for (int i = 0; i < an && ok; i++) {
                /* NAME owner = pointer 0xC00C (sah untuk owner),
                 * TYPE persis mode (tidak ada CNAME tercampur di
                 * owner yang sama), CLASS=IN, TTL=60 persis. */
                if (p + 12 > (size_t)wl || w[p] != 0xC0 || w[p + 1] != 0x0C ||
                    w[p + 2] != (uint8_t)(qt >> 8) || w[p + 3] != (uint8_t)qt ||
                    w[p + 4] != 0 || w[p + 5] != 1 ||
                    w[p + 6] != 0 || w[p + 7] != 0 || w[p + 8] != 0 || w[p + 9] != 60)
                    { ok = 0; break; }
                size_t rdlen = ((size_t)w[p + 10] << 8) | w[p + 11];
                size_t rd = p + 12, end = rd + rdlen;
                if (end > (size_t)wl) { ok = 0; break; }
                int c = -1;
                if (modes[m] == DNSTT_MODE_MX)
                    c = rdlen >= 3 ? strict_rdata_name(w, rd + 2, end) : -1, ok = c > 0 && (size_t)c == rdlen - 2;
                else if (modes[m] == DNSTT_MODE_SRV)
                    c = rdlen >= 7 ? strict_rdata_name(w, rd + 6, end) : -1, ok = c > 0 && (size_t)c == rdlen - 6;
                else if (modes[m] == DNSTT_MODE_PTR)
                    c = strict_rdata_name(w, rd, end), ok = c > 0 && (size_t)c == rdlen;
                else {
                    size_t q = rd + 4; ok = rdlen >= 7;
                    for (int si = 0; si < 3 && ok; si++) {
                        if (q >= end) { ok = 0; break; }
                        size_t sl = w[q++]; if (q + sl > end) { ok = 0; break; } q += sl;
                    }
                    if (ok) { c = strict_rdata_name(w, q, end); ok = c > 0 && (size_t)c == end - q; }
                }
                if (nrr < 64) { rr_off[nrr] = p; rr_len[nrr] = end - p; nrr++; }
                p = end;
            }
            /* ANCOUNT persis jumlah RR terparse, tidak ada RR
             * duplikat persis (nomor potong membedakan tiap RR;
             * resolver membuang duplikat), dan ekor wire adalah
             * OPT sah: root, type 41, class 4096, TTL 0, rdlen 0. */
            if (!ok || nrr != an || p + 11 != (size_t)wl ||
                w[p] != 0 || w[p + 1] != 0 || w[p + 2] != 41 ||
                w[p + 3] != 0x10 || w[p + 4] != 0 ||
                w[p + 5] != 0 || w[p + 6] != 0 || w[p + 7] != 0 || w[p + 8] != 0 ||
                w[p + 9] != 0 || w[p + 10] != 0) { ok = 0; break; }
            for (int i = 0; i < nrr && ok; i++)
                for (int j = i + 1; j < nrr; j++)
                    if (rr_len[i] == rr_len[j] &&
                        memcmp(w + rr_off[i], w + rr_off[j], rr_len[i]) == 0) ok = 0;
            if (!ok) break;
            /* urutan RR dibalik = resolver mengacak RRset */
            memcpy(w2, w, 12 + qi.question_len);
            size_t o2 = 12 + qi.question_len;
            for (int i = 0; i < nrr; i++) {
                memcpy(w2 + o2, w + rr_off[nrr - 1 - i], rr_len[nrr - 1 - i]);
                o2 += rr_len[nrr - 1 - i];
            }
            memcpy(w2 + o2, w + p, 11); o2 += 11;
            int ol = dnstt_extract_downstream(w2, o2, dom, modes[m], out, sizeof out);
            if (ol < (int)plen || memcmp(out, payload, plen) != 0) ok = 0;
        }
        char msg[96];
        snprintf(msg, sizeof msg, "%s wire ketat bersih + round-trip RR terbalik", names[m]);
        CHECK(ok, msg);
    }
}

/* Decoder harus menolak wire rusak tanpa crash/hang: bit label
 * reserved 01/10 di nama RDATA, pointer kompresi melingkar
 * (batas lompatan), RDLENGTH melewati akhir paket, ANCOUNT
 * bohong. Pointer sah di nama RDATA tetap diterima decoder
 * (resolver perantara boleh mengompresi ulang) — yang dilarang
 * hanya encoder KITA menghasilkannya (tes ketat di atas). */
static void test_mx_srv_decoder_malformed(void) {
    printf("Decoder MX/SRV menolak wire rusak:\n");
    static uint8_t payload[200];
    for (int i = 0; i < 200; i++) payload[i] = (uint8_t)(i * 13 + 7);
    dnstt_mode modes[2] = { DNSTT_MODE_MX, DNSTT_MODE_SRV };
    const char *names[2] = { "MX", "SRV" };
    for (int m = 0; m < 2; m++) {
        dnstt_query_info qi; memset(&qi, 0, sizeof qi);
        size_t o = 0;
        const char *qn = "x.ns2.embeng.biz.id"; const char *pp = qn;
        while (*pp) { const char *dot = strchr(pp, '.');
            size_t l = dot ? (size_t)(dot - pp) : strlen(pp);
            qi.question[o++] = (uint8_t)l; memcpy(qi.question + o, pp, l); o += l;
            if (!dot) break; pp = dot + 1; }
        qi.question[o++] = 0; qi.qname_wire_len = o; qi.domain_wire_off = 2;
        uint16_t qt = dnstt_mode_qtype(modes[m]);
        qi.question[o++] = (uint8_t)(qt >> 8); qi.question[o++] = (uint8_t)qt;
        qi.question[o++] = 0; qi.question[o++] = 1;
        qi.question_len = o; qi.qclass = 1; qi.has_opt = 1; qi.id = 0x1234;
        static uint8_t w[4096], out[4096];
        int wl = dnstt_server_build_response(&qi, modes[m], payload, 200, w, sizeof w);
        size_t rr = 12 + qi.question_len;                 /* RR pertama */
        size_t name_at = rr + 12 + (modes[m] == DNSTT_MODE_MX ? 2 : 6);
        int ok = wl > 0;
        struct { const char *what; int kind; } cases[] = {
            { "label reserved 01", 0 }, { "label reserved 10", 1 },
            { "pointer melingkar", 2 }, { "rdlen melewati paket", 3 },
            { "ancount bohong", 4 },
        };
        for (size_t ci = 0; ci < sizeof cases / sizeof *cases && ok; ci++) {
            static uint8_t bad[4096];
            memcpy(bad, w, (size_t)wl);
            switch (cases[ci].kind) {
            case 0: bad[name_at] = 0x40; break;
            case 1: bad[name_at] = 0x80; break;
            case 2: bad[name_at] = 0xC0; bad[name_at + 1] = (uint8_t)name_at; break;
            case 3: bad[rr + 10] = 0xFF; bad[rr + 11] = 0xFF; break;
            case 4: bad[6] = 0; bad[7] = 99; break;
            }
            int ol = dnstt_extract_downstream(bad, (size_t)wl, "ns2.embeng.biz.id",
                                              modes[m], out, sizeof out);
            if (ol > 0) ok = 0;
        }
        char msg[96];
        snprintf(msg, sizeof msg, "%s decoder menolak reserved/loop/rdlen/ancount rusak", names[m]);
        CHECK(ok, msg);
    }
}

/* 4 jebakan wire MX/SRV lewat resolver ketat (8.8.8.8):
 * (1) off-by-one 255: nama exchange/target bentuk ringan TANPA
 *     suffix domain, 250 char base32 = label 63+63+63+61, wire
 *     250 + 4 byte panjang + 1 root = tepat 255 (bukan 4x63=257).
 * (2) alfabet nama hanya base32 a-z2-7 tanpa padding '=' (LDH,
 *     selamat randomisasi case 0x20 — dites di test_mx_srv_light).
 * (3) preference/priority = nomor potong: payload identik (nol)
 *     tetap beda RDATA (anti-dedup), urutan acak bisa disusun
 *     ulang; target SRV tidak pernah root telanjang saat
 *     membawa data (potongan 1-4 byte di weight+port).
 * (4) OPT balasan bersih 11 byte, tidak menggemakan RDATA OPT
 *     query (ECS 8.8.8.8), budget dari UDP size yang diiklankan
 *     resolver di query (1232/1400), bukan EDNS client. */
static void traps_qi(dnstt_query_info *qi, dnstt_mode mode) {
    memset(qi, 0, sizeof *qi);
    size_t o = 0;
    const char *qn = "x.ns2.embeng.biz.id"; const char *pp = qn;
    while (*pp) { const char *dot = strchr(pp, '.');
        size_t l = dot ? (size_t)(dot - pp) : strlen(pp);
        qi->question[o++] = (uint8_t)l; memcpy(qi->question + o, pp, l); o += l;
        if (!dot) break; pp = dot + 1; }
    qi->question[o++] = 0; qi->qname_wire_len = o; qi->domain_wire_off = 2;
    uint16_t qt = dnstt_mode_qtype(mode);
    qi->question[o++] = (uint8_t)(qt >> 8); qi->question[o++] = (uint8_t)qt;
    qi->question[o++] = 0; qi->question[o++] = 1;
    qi->question_len = o; qi->qclass = 1; qi->has_opt = 1; qi->id = 0x1234;
}

static void test_mx_srv_traps(void) {
    printf("4 jebakan wire MX/SRV (255/base32/nomor potong/OPT):\n");
    static uint8_t payload[4096], w[16384], w2[16384], out[8192];
    uint32_t s = 999;
    for (int i = 0; i < 4096; i++) { s = s * 1664525u + 1013904223u; payload[i] = (uint8_t)(s >> 24); }
    /* (1)+(2) potongan penuh: nama tepat 255 oktet, label
     * 63+63+63+61, semua char a-z2-7 (tanpa '='). */
    struct { dnstt_mode mode; size_t plen; size_t hdr; const char *name; } full[] = {
        { DNSTT_MODE_MX, 156, 2, "MX" }, { DNSTT_MODE_SRV, 160, 6, "SRV" },
        { DNSTT_MODE_PTR, 155, 0, "PTR" },
    };
    for (size_t f = 0; f < sizeof full / sizeof *full; f++) {
        dnstt_query_info qi; traps_qi(&qi, full[f].mode);
        int wl = dnstt_server_build_response(&qi, full[f].mode, payload,
                                             full[f].plen, w, sizeof w);
        size_t rd = 12 + qi.question_len + 12;
        size_t q = rd + full[f].hdr;
        int lens[8], nlab = 0, chars_ok = 1;
        size_t start = q;
        while (wl > 0 && w[q] && nlab < 8) {
            lens[nlab++] = w[q];
            for (int j = 1; j <= w[q]; j++) {
                uint8_t c = w[q + j];
                if (!((c >= 'a' && c <= 'z') || (c >= '2' && c <= '7')))
                    chars_ok = 0;
            }
            q += 1 + w[q];
        }
        char msg[128];
        snprintf(msg, sizeof msg,
                 "%s nama penuh tepat 255 oktet (63+63+63+61), base32 a-z2-7 tanpa =",
                 full[f].name);
        CHECK(wl > 0 && nlab == 4 && lens[0] == 63 && lens[1] == 63 &&
              lens[2] == 63 && lens[3] == 61 &&
              q + 1 - start == 255 && chars_ok, msg);
    }
    /* (3) payload nol identik: preference/priority membedakan
     * tiap RR (dedup resolver tidak menghapus), urutan dibalik
     * tetap terdekode utuh. */
    memset(payload, 0, 1000);
    dnstt_mode modes[2] = { DNSTT_MODE_MX, DNSTT_MODE_SRV };
    const char *names[2] = { "MX", "SRV" };
    for (int m = 0; m < 2; m++) {
        dnstt_query_info qi; traps_qi(&qi, modes[m]);
        int wl = dnstt_server_build_response(&qi, modes[m], payload, 1000,
                                             w, sizeof w);
        int an = wl > 0 ? (w[6] << 8) | w[7] : 0;
        size_t rr_off[64], rr_len[64]; int nrr = 0, seq_ok = 1, distinct = 1;
        size_t p = 12 + qi.question_len;
        for (int i = 0; i < an; i++) {
            size_t rdlen = ((size_t)w[p + 10] << 8) | w[p + 11];
            int seq = (w[p + 12] << 8) | w[p + 13];
            if (seq != i) seq_ok = 0;
            if (nrr < 64) { rr_off[nrr] = p; rr_len[nrr] = 12 + rdlen; nrr++; }
            p += 12 + rdlen;
        }
        for (int i = 0; i < nrr; i++)
            for (int j = i + 1; j < nrr; j++)
                if (rr_len[i] == rr_len[j] &&
                    memcmp(w + rr_off[i], w + rr_off[j], rr_len[i]) == 0)
                    distinct = 0;
        memcpy(w2, w, 12 + qi.question_len);
        size_t o2 = 12 + qi.question_len;
        for (int i = 0; i < nrr; i++) {
            memcpy(w2 + o2, w + rr_off[nrr - 1 - i], rr_len[nrr - 1 - i]);
            o2 += rr_len[nrr - 1 - i];
        }
        memcpy(w2 + o2, w + p, 11); o2 += 11;
        int ol = dnstt_extract_downstream(w2, o2, "ns2.embeng.biz.id",
                                          modes[m], out, sizeof out);
        char msg[128];
        snprintf(msg, sizeof msg,
                 "%s payload nol: nomor potong di %s, RR tak identik, acak terdekode",
                 names[m], m == 0 ? "preference" : "priority");
        CHECK(wl > 0 && seq_ok && distinct && ol == 1000 &&
              memcmp(out, payload, 1000) == 0, msg);
    }
    /* (3b) target SRV tidak root telanjang saat membawa data:
     * potongan terakhir 1-4 byte (data di weight+port). */
    {
        size_t plens[] = { 1, 2, 3, 4, 161, 162, 163, 164 };
        int ok = 1;
        for (size_t pi = 0; pi < sizeof plens / sizeof *plens && ok; pi++) {
            for (int zero = 0; zero < 2 && ok; zero++) {
                if (zero) memset(payload, 0, plens[pi]);
                else for (size_t i = 0; i < plens[pi]; i++)
                    payload[i] = (uint8_t)(i * 29 + 3);
                dnstt_query_info qi; traps_qi(&qi, DNSTT_MODE_SRV);
                int wl = dnstt_server_build_response(&qi, DNSTT_MODE_SRV,
                                                     payload, plens[pi],
                                                     w, sizeof w);
                if (wl <= 0) { ok = 0; break; }
                int an = (w[6] << 8) | w[7];
                size_t p = 12 + qi.question_len;
                for (int i = 0; i < an; i++) {
                    size_t rdlen = ((size_t)w[p + 10] << 8) | w[p + 11];
                    /* target = RDATA+6; root telanjang = rdlen 7
                     * dan byte target 0 */
                    if (rdlen < 8 || w[p + 12 + 6] == 0) ok = 0;
                    p += 12 + rdlen;
                }
                int ol = dnstt_extract_downstream(w, (size_t)wl,
                                                  "ns2.embeng.biz.id",
                                                  DNSTT_MODE_SRV, out,
                                                  sizeof out);
                /* ekor 1-3 byte: weight+port tetap 4 byte,
                 * sisanya bantalan nol (deframer membuangnya,
                 * sama seperti bantalan AAAA) */
                if (ol < (int)plens[pi] || ol > (int)plens[pi] + 3 ||
                    memcmp(out, payload, plens[pi]) != 0) ok = 0;
                for (int k = (int)plens[pi]; k < ol; k++)
                    if (out[k] != 0) ok = 0;
            }
        }
        /* kosong tetap root + terdekode 0 (tidak membawa data) */
        dnstt_query_info qi; traps_qi(&qi, DNSTT_MODE_SRV);
        int wl = dnstt_server_build_response(&qi, DNSTT_MODE_SRV, payload, 0,
                                             w, sizeof w);
        int ol = wl > 0 ? dnstt_extract_downstream(w, (size_t)wl,
                                                   "ns2.embeng.biz.id",
                                                   DNSTT_MODE_SRV, out,
                                                   sizeof out) : -1;
        CHECK(ok && ol == 0,
              "SRV target tak pernah root telanjang saat membawa data (1-4 byte ekor)");
    }
    /* (4) query resolver ber-ECS: OPT balasan bersih 11 byte,
     * budget = UDP size iklan resolver (1232/1400). */
    for (int m = 0; m < 2; m++) {
        int limits[2] = { 1232, 1400 };
        int ok = 1;
        for (int li = 0; li < 2 && ok; li++) {
            uint8_t q[512]; size_t o = 0;
            q[o++] = 0x42; q[o++] = 0x42; q[o++] = 0x01; q[o++] = 0x00;
            q[o++] = 0; q[o++] = 1; q[o++] = 0; q[o++] = 0;
            q[o++] = 0; q[o++] = 0; q[o++] = 0; q[o++] = 1;
            const char *qn = "x.ns2.embeng.biz.id"; const char *pp = qn;
            while (*pp) { const char *dot = strchr(pp, '.');
                size_t l = dot ? (size_t)(dot - pp) : strlen(pp);
                q[o++] = (uint8_t)l; memcpy(q + o, pp, l); o += l;
                if (!dot) break; pp = dot + 1; }
            q[o++] = 0;
            uint16_t qt = dnstt_mode_qtype(modes[m]);
            q[o++] = (uint8_t)(qt >> 8); q[o++] = (uint8_t)qt;
            q[o++] = 0; q[o++] = 1;
            /* OPT resolver: class=limit, RDATA=ECS (opsi 8) */
            q[o++] = 0; q[o++] = 0; q[o++] = 41;
            q[o++] = (uint8_t)(limits[li] >> 8); q[o++] = (uint8_t)limits[li];
            q[o++] = 0; q[o++] = 0; q[o++] = 0; q[o++] = 0;
            q[o++] = 0; q[o++] = 11;               /* rdlen ECS */
            q[o++] = 0; q[o++] = 8; q[o++] = 0; q[o++] = 7;
            q[o++] = 0; q[o++] = 1; q[o++] = 24; q[o++] = 0;
            q[o++] = 203; q[o++] = 0; q[o++] = 113;
            dnstt_query_info qi;
            if (dnstt_server_parse_query(q, o, "ns2.embeng.biz.id", 4096, 0,
                                         &qi) != 0 ||
                qi.rcode != 0 || !qi.has_opt ||
                qi.requester_payload != limits[li]) { ok = 0; break; }
            int cap = dnstt_server_mode_capacity(modes[m], limits[li]);
            for (int i = 0; i < cap; i++) payload[i] = (uint8_t)(i * 17 + 5);
            int wl = dnstt_server_build_response(&qi, modes[m], payload,
                                                 (size_t)cap, w, sizeof w);
            static const uint8_t clean_opt[11] =
                { 0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0 };
            if (wl <= 0 || wl > limits[li] || wl < 11 ||
                memcmp(w + wl - 11, clean_opt, 11) != 0 ||
                w[10] != 0 || w[11] != 1) ok = 0;
        }
        char msg[128];
        snprintf(msg, sizeof msg,
                 "%s OPT balasan bersih 11 byte, ECS tak digema, budget iklan resolver 1232/1400",
                 names[m]);
        CHECK(ok, msg);
    }
}

/* Jebakan NAPTR (QTYPE 35), bentuk bersih FLAGS="U":
 * order=nomor potong (anti-acak/dedup), preference=2 byte data,
 * SERVICES=base32 <=255 char, REGEXP="!^.*$!<base32>!" substitusi
 * RFC 3403 sah tanpa '!' di payload, replacement root 0x00 tanpa
 * kompresi, nol byte kontrol. Bentuk lama byte mentah di tiga
 * string (1082B @1400) diduga dibuang parser terstruktur 8.8.8.8;
 * decoder dual-accept bentuk lama + FLAGS="P". Kapasitas bersih
 * 651B @1400, tetap di atas AAAA 585. */
static void test_naptr_traps(void) {
    printf("Jebakan NAPTR (order/preference/string/replacement):\n");
    static uint8_t payload[4096], w[16384], w2[16384], out[8192];
    /* payload nol identik 2000 byte: order membedakan RR */
    memset(payload, 0, 2000);
    dnstt_query_info qi; traps_qi(&qi, DNSTT_MODE_NAPTR);
    int wl = dnstt_server_build_response(&qi, DNSTT_MODE_NAPTR, payload,
                                         2000, w, sizeof w);
    int an = wl > 0 ? (w[6] << 8) | w[7] : 0;
    size_t rr_off[64], rr_len[64]; int nrr = 0;
    int order_ok = 1, distinct = 1, strings_ok = 1, repl_ok = 1;
    int control_bytes = 0, clean_ok = 1;
    size_t p = 12 + qi.question_len;
    for (int i = 0; i < an; i++) {
        size_t rdlen = ((size_t)w[p + 10] << 8) | w[p + 11];
        size_t rd = p + 12, end = rd + rdlen;
        int order = (w[rd] << 8) | w[rd + 1];
        if (order != i) order_ok = 0;
        size_t q = rd + 4;
        const uint8_t *strs[3]; size_t slens[3] = { 0, 0, 0 };
        for (int si = 0; si < 3; si++) {
            if (q >= end) { strings_ok = 0; break; }
            size_t sl = w[q++];
            if (sl > 255 || q + sl > end) strings_ok = 0;
            strs[si] = w + q; slens[si] = sl;
            for (size_t k = 0; k < sl && q + k < end; k++)
                if (w[q + k] < 0x20 || w[q + k] == 0x7f) control_bytes = 1;
            q += sl;
        }
        /* FLAGS="U" persis, SERVICES base32 a-z2-7, REGEXP
         * terbungkus !^.*$!...! tanpa '!' di payload base32 */
        if (!(slens[0] == 1 && strs[0][0] == 'U' &&
              slens[2] >= 7 && memcmp(strs[2], "!^.*$!", 6) == 0 &&
              strs[2][slens[2] - 1] == '!')) clean_ok = 0;
        for (size_t k = 0; k < slens[1]; k++) {
            uint8_t c = strs[1][k];
            if (!((c >= 'a' && c <= 'z') || (c >= '2' && c <= '7')))
                clean_ok = 0;
        }
        for (size_t k = 6; k + 1 < slens[2]; k++) {
            uint8_t c = strs[2][k];
            if (!((c >= 'a' && c <= 'z') || (c >= '2' && c <= '7')))
                clean_ok = 0;
        }
        /* replacement: tepat root 0x00, tanpa pointer kompresi */
        if (q + 1 != end || w[q] != 0) repl_ok = 0;
        if (nrr < 64) { rr_off[nrr] = p; rr_len[nrr] = 12 + rdlen; nrr++; }
        p = end;
    }
    for (int i = 0; i < nrr; i++)
        for (int j = i + 1; j < nrr; j++)
            if (rr_len[i] == rr_len[j] &&
                memcmp(w + rr_off[i], w + rr_off[j], rr_len[i]) == 0)
                distinct = 0;
    memcpy(w2, w, 12 + qi.question_len);
    size_t o2 = 12 + qi.question_len;
    for (int i = 0; i < nrr; i++) {
        memcpy(w2 + o2, w + rr_off[nrr - 1 - i], rr_len[nrr - 1 - i]);
        o2 += rr_len[nrr - 1 - i];
    }
    memcpy(w2 + o2, w + p, 11); o2 += 11;
    int ol = dnstt_extract_downstream(w2, o2, "ns2.embeng.biz.id",
                                      DNSTT_MODE_NAPTR, out, sizeof out);
    CHECK(wl > 0 && order_ok && distinct && strings_ok && repl_ok &&
          ol >= 2000 && memcmp(out, payload, 2000) == 0,
          "NAPTR order=nomor potong, string <=255, replacement root tanpa kompresi, acak terdekode");
    CHECK(clean_ok && !control_bytes,
          "NAPTR FLAGS=U, SERVICES base32, REGEXP !^.*$!<base32>!, nol byte kontrol");
    CHECK(dnstt_server_mode_capacity(DNSTT_MODE_NAPTR, 1400) == 651,
          "NAPTR kapasitas bentuk bersih 651B @1400 (> AAAA 585)");
    /* Dual-accept decoder: bentuk lama byte mentah + FLAGS="P".
     * Bangun wire manual satu RR tiap bentuk, payload dikenal. */
    {
        int dual_ok = 1;
        /* lama: order0 pref 'A','B' flags/service/regexp mentah
         * ber-kontrol, replacement root -> "AB" + 3 string */
        uint8_t raw_old[] = { 0, 0, 'A', 'B',
                              3, 0x00, 0x01, 'x',
                              2, 'y', 0x1f,
                              1, 'z', 0 };
        /* P: order0 pref 'A','B' flags P, services base32("hello"
         * tanpa 2 byte pref: encode "llo"), regexp kosong, root */
        char enc[64]; int el = base32_encode((const uint8_t *)"llo", 3,
                                             enc, sizeof enc);
        uint8_t raw_p[128]; size_t rp = 0;
        raw_p[rp++] = 0; raw_p[rp++] = 0; raw_p[rp++] = 'A'; raw_p[rp++] = 'B';
        raw_p[rp++] = 1; raw_p[rp++] = 'P';
        raw_p[rp++] = (uint8_t)el; memcpy(raw_p + rp, enc, (size_t)el); rp += (size_t)el;
        raw_p[rp++] = 0; raw_p[rp++] = 0;
        const uint8_t *rdatas[2] = { raw_old, raw_p };
        size_t rdlens[2] = { sizeof raw_old, rp };
        const char *want[2] = { "AB", "ABllo" };
        size_t want_extra[2] = { 6, 0 };
        for (int f = 0; f < 2; f++) {
            dnstt_query_info qi2; traps_qi(&qi2, DNSTT_MODE_NAPTR);
            memcpy(w, "\x12\x34\x84\x00\x00\x01\x00\x01\x00\x00\x00\x01", 12);
            memcpy(w + 12, qi2.question, qi2.question_len);
            size_t o = 12 + qi2.question_len;
            w[o++] = 0xC0; w[o++] = 0x0C;
            w[o++] = 0; w[o++] = 35; w[o++] = 0; w[o++] = 1;
            w[o++] = 0; w[o++] = 0; w[o++] = 0; w[o++] = 60;
            w[o++] = (uint8_t)(rdlens[f] >> 8); w[o++] = (uint8_t)rdlens[f];
            memcpy(w + o, rdatas[f], rdlens[f]); o += rdlens[f];
            memcpy(w + o, "\x00\x00\x29\x10\x00\x00\x00\x00\x00\x00\x00", 11);
            o += 11;
            int ol2 = dnstt_extract_downstream(w, o, "ns2.embeng.biz.id",
                                               DNSTT_MODE_NAPTR, out,
                                               sizeof out);
            if (ol2 != (int)(strlen(want[f]) + want_extra[f]) ||
                memcmp(out, want[f], strlen(want[f])) != 0) dual_ok = 0;
            if (f == 0 && ol2 == 8 &&
                !(out[2] == 0x00 && out[3] == 0x01 && out[4] == 'x' &&
                  out[5] == 'y' && out[6] == 0x1f && out[7] == 'z'))
                dual_ok = 0;
        }
        CHECK(dual_ok, "NAPTR decoder dual-accept bentuk lama mentah + FLAGS=P");
    }
}

/* Cross-check kursor decoder: AAAA RDLENGTH konstan 16 jalan,
 * MX/SRV/NAPTR RDLENGTH variabel gagal pra-sesi di lapangan.
 * Buktikan kursor extract_downstream maju persis rdlen tiap RR
 * (o = rd + rdlen) pada ANCOUNT>1 dengan rdlen beda-beda
 * (potongan penuh + ekor pendek), urutan RR dibalik resolver. */
static void test_decoder_cursor_variable_rdata(void) {
    printf("Kursor decoder RDATA variabel ANCOUNT>1:\n");
    static uint8_t payload[4096], w[16384], w2[16384], out[8192];
    uint32_t s = 4242;
    for (int i = 0; i < 4096; i++) { s = s * 1664525u + 1013904223u; payload[i] = (uint8_t)(s >> 24); }
    struct { dnstt_mode mode; size_t plen; const char *name; } cases[] = {
        { DNSTT_MODE_MX, 400, "MX" },     /* 156+156+88 */
        { DNSTT_MODE_SRV, 400, "SRV" },   /* 160+160+80 */
        { DNSTT_MODE_NAPTR, 700, "NAPTR" }, /* 316+316+68 */
        { DNSTT_MODE_PTR, 400, "PTR" },   /* 155+155+90 */
    };
    for (size_t ci = 0; ci < sizeof cases / sizeof *cases; ci++) {
        dnstt_query_info qi; traps_qi(&qi, cases[ci].mode);
        int wl = dnstt_server_build_response(&qi, cases[ci].mode, payload,
                                             cases[ci].plen, w, sizeof w);
        int an = wl > 0 ? (w[6] << 8) | w[7] : 0;
        size_t rr_off[64], rr_len[64], rdlens[64]; int nrr = 0;
        size_t p = 12 + qi.question_len;
        int walk_ok = wl > 0 && an > 1;
        for (int i = 0; i < an && walk_ok; i++) {
            if (p + 12 > (size_t)wl) { walk_ok = 0; break; }
            size_t rdlen = ((size_t)w[p + 10] << 8) | w[p + 11];
            if (p + 12 + rdlen > (size_t)wl) { walk_ok = 0; break; }
            rr_off[nrr] = p; rr_len[nrr] = 12 + rdlen;
            rdlens[nrr] = rdlen; nrr++;
            p += 12 + rdlen; /* kursor persis seperti decoder */
        }
        int varied = 0;
        for (int i = 1; i < nrr; i++) if (rdlens[i] != rdlens[0]) varied = 1;
        /* ekor wire harus tepat OPT 11 byte sesudah RR terakhir */
        if (p + 11 != (size_t)wl) walk_ok = 0;
        memcpy(w2, w, 12 + qi.question_len);
        size_t o2 = 12 + qi.question_len;
        for (int i = 0; i < nrr; i++) {
            memcpy(w2 + o2, w + rr_off[nrr - 1 - i], rr_len[nrr - 1 - i]);
            o2 += rr_len[nrr - 1 - i];
        }
        memcpy(w2 + o2, w + p, 11); o2 += 11;
        int ol = dnstt_extract_downstream(w2, o2, "ns2.embeng.biz.id",
                                          cases[ci].mode, out, sizeof out);
        char msg[128];
        snprintf(msg, sizeof msg,
                 "%s rdlen variabel (%d RR) kursor persis, acak terdekode utuh",
                 cases[ci].name, an);
        CHECK(walk_ok && varied && ol >= (int)cases[ci].plen &&
              memcmp(out, payload, cases[ci].plen) == 0, msg);
    }
}

/* Spesifik kursor Daniel: (1) RR berikutnya dijangkar
 * rdata_start+rdlength, bukan posisi parser field; bounds vs
 * panjang paket. (2) NAPTR FLAGS="P" overhead tepat 9 byte di
 * luar SERVICES; ekor 00 hilang = ditolak. (3) Loop berhenti di
 * ANCOUNT, filter type==qtype, OPT 41 tidak pernah ditelan. */
static size_t traps_manual_rr(uint8_t *w, size_t o, uint16_t type,
                              const uint8_t *rdata, size_t rdlen) {
    w[o++] = 0xC0; w[o++] = 0x0C;
    w[o++] = (uint8_t)(type >> 8); w[o++] = (uint8_t)type;
    w[o++] = 0; w[o++] = 1;
    w[o++] = 0; w[o++] = 0; w[o++] = 0; w[o++] = 60;
    w[o++] = (uint8_t)(rdlen >> 8); w[o++] = (uint8_t)rdlen;
    memcpy(w + o, rdata, rdlen);
    return o + rdlen;
}

static void test_decoder_cursor_specifics(void) {
    printf("Spesifik kursor decoder (jangkar rdlen/P 9 byte/OPT):\n");
    static uint8_t payload[1024], w[8192], w2[8192], out[4096];
    for (int i = 0; i < 1024; i++) payload[i] = (uint8_t)(i * 31 + 7);
    /* (2) FLAGS="P": rdlen = 9 + len(SERVICES) persis */
    {
        char enc[64];
        int el = base32_encode((const uint8_t *)"llo", 3, enc, sizeof enc);
        uint8_t rdata[128]; size_t rp = 0;
        rdata[rp++] = 0; rdata[rp++] = 0;          /* ORDER */
        rdata[rp++] = 'A'; rdata[rp++] = 'B';      /* PREFERENCE */
        rdata[rp++] = 1; rdata[rp++] = 'P';        /* FLAGS */
        rdata[rp++] = (uint8_t)el;                 /* SERVICES */
        memcpy(rdata + rp, enc, (size_t)el); rp += (size_t)el;
        rdata[rp++] = 0;                           /* REGEXP kosong */
        rdata[rp++] = 0;                           /* REPLACEMENT root */
        int ok = rp == (size_t)(9 + el);
        /* varian ekor hilang: tanpa REPLACEMENT, tanpa REGEXP 00 */
        for (int variant = 0; variant < 3; variant++) {
            dnstt_query_info qi; traps_qi(&qi, DNSTT_MODE_NAPTR);
            memcpy(w, "\x12\x34\x84\x00\x00\x01\x00\x01\x00\x00\x00\x01", 12);
            memcpy(w + 12, qi.question, qi.question_len);
            size_t o = 12 + qi.question_len;
            size_t use = rp;
            uint8_t tmp[128]; memcpy(tmp, rdata, rp);
            if (variant == 1) use = rp - 1;        /* REPLACEMENT hilang */
            if (variant == 2) {                    /* REGEXP 00 hilang */
                memmove(tmp + rp - 2, tmp + rp - 1, 1);
                use = rp - 1;
            }
            o = traps_manual_rr(w, o, 35, tmp, use);
            memcpy(w + o, "\x00\x00\x29\x10\x00\x00\x00\x00\x00\x00\x00", 11);
            o += 11;
            int ol = dnstt_extract_downstream(w, o, "ns2.embeng.biz.id",
                                              DNSTT_MODE_NAPTR, out,
                                              sizeof out);
            if (variant == 0) {
                if (ol != 5 || memcmp(out, "ABllo", 5) != 0) ok = 0;
            } else if (ol > 0) ok = 0;
        }
        CHECK(ok, "NAPTR FLAGS=P overhead 9 byte, ekor 00 hilang ditolak");
    }
    /* (1) byte sisa di RDATA MX/NAPTR ditolak; kursor tetap
     * rd+rdlen (RR sesudahnya tidak ikut rusak di wire sah) */
    {
        int ok = 1;
        dnstt_mode modes[2] = { DNSTT_MODE_MX, DNSTT_MODE_NAPTR };
        for (int m = 0; m < 2; m++) {
            dnstt_query_info qi; traps_qi(&qi, modes[m]);
            int wl = dnstt_server_build_response(&qi, modes[m], payload,
                                                 400, w, sizeof w);
            if (wl <= 0) { ok = 0; break; }
            /* sisipkan 1 byte sisa di akhir RDATA RR pertama:
             * rdlen+1, geser sisa wire */
            size_t rr = 12 + qi.question_len;
            size_t rdlen = ((size_t)w[rr + 10] << 8) | w[rr + 11];
            size_t at = rr + 12 + rdlen;
            memmove(w + at + 1, w + at, (size_t)wl - at);
            w[at] = 0;
            rdlen++;
            w[rr + 10] = (uint8_t)(rdlen >> 8);
            w[rr + 11] = (uint8_t)rdlen;
            int ol = dnstt_extract_downstream(w, (size_t)wl + 1,
                                              "ns2.embeng.biz.id", modes[m],
                                              out, sizeof out);
            if (ol > 0) ok = 0;
        }
        CHECK(ok, "MX/NAPTR byte sisa sesudah nama/replacement ditolak (jangkar rdlen)");
    }
    /* (3) OPT 41 + RR tipe lain di answer dilewati, loop berhenti
     * di ANCOUNT (OPT additional tidak ditelan) */
    {
        dnstt_query_info qi; traps_qi(&qi, DNSTT_MODE_MX);
        int wl = dnstt_server_build_response(&qi, DNSTT_MODE_MX, payload,
                                             400, w, sizeof w);
        int an = (w[6] << 8) | w[7];
        memcpy(w2, w, 12 + qi.question_len);
        size_t o2 = 12 + qi.question_len;
        uint8_t opt_rdata[11] = { 0, 0, 8, 0, 7, 0, 1, 24, 0, 203, 0 };
        o2 = traps_manual_rr(w2, o2, 41, opt_rdata, sizeof opt_rdata);
        uint8_t aaaa_rdata[16] = { 0 };
        o2 = traps_manual_rr(w2, o2, 28, aaaa_rdata, sizeof aaaa_rdata);
        size_t answers = (size_t)wl - 11 - (12 + qi.question_len);
        memcpy(w2 + o2, w + 12 + qi.question_len, answers);
        o2 += answers;
        memcpy(w2 + o2, w + wl - 11, 11); o2 += 11;
        w2[6] = (uint8_t)((an + 2) >> 8); w2[7] = (uint8_t)(an + 2);
        int ol = dnstt_extract_downstream(w2, o2, "ns2.embeng.biz.id",
                                          DNSTT_MODE_MX, out, sizeof out);
        CHECK(wl > 0 && ol >= 400 && memcmp(out, payload, 400) == 0,
              "OPT 41 + RR tipe lain di answer dilewati, berhenti di ANCOUNT");
    }
}

/* Owner NAME tidak boleh diasumsikan pointer 0xC00C 2 byte:
 * 8.8.8.8 me-serialize ulang jawaban — RR pertama bisa nama
 * penuh, pointer bisa menunjuk offset lain. Decoder skip_name
 * jalan label demi label sampai 0x00 (+1) atau pointer (+2)
 * sebelum header 10 byte. Tes campuran pointer/full/pointer
 * suffix dalam satu RRset. Plus case: exchange/target MX/SRV
 * base32 case-insensitive (bukan base64), SERVICES NAPTR
 * case-preserving tapi payload base32 tetap selamat difold. */
static void test_decoder_owner_name_case(void) {
    printf("Owner NAME re-serialize + case-folding:\n");
    static uint8_t payload[1024], w[16384], w2[16384], out[4096];
    uint32_t s = 777;
    for (int i = 0; i < 1024; i++) { s = s * 1664525u + 1013904223u; payload[i] = (uint8_t)(s >> 24); }
    dnstt_mode modes[3] = { DNSTT_MODE_MX, DNSTT_MODE_SRV, DNSTT_MODE_NAPTR };
    const char *names[3] = { "MX", "SRV", "NAPTR" };
    for (int m = 0; m < 3; m++) {
        dnstt_query_info qi; traps_qi(&qi, modes[m]);
        int wl = dnstt_server_build_response(&qi, modes[m], payload, 700,
                                             w, sizeof w);
        int an = wl > 0 ? (w[6] << 8) | w[7] : 0;
        memcpy(w2, w, 12 + qi.question_len);
        size_t o2 = 12 + qi.question_len;
        size_t p = 12 + qi.question_len;
        int ok = wl > 0 && an >= 3;
        for (int i = 0; i < an && ok; i++) {
            if (w[p] != 0xC0 || w[p + 1] != 0x0C) { ok = 0; break; }
            size_t rdlen = ((size_t)w[p + 10] << 8) | w[p + 11];
            if (i % 3 == 0) {              /* pointer ke qname */
                w2[o2++] = 0xC0; w2[o2++] = 0x0C;
            } else if (i % 3 == 1) {       /* nama penuh */
                memcpy(w2 + o2, qi.question, qi.qname_wire_len);
                o2 += qi.qname_wire_len;
            } else {                       /* pointer ke suffix domain */
                size_t off = 12 + qi.domain_wire_off;
                w2[o2++] = (uint8_t)(0xC0 | (off >> 8));
                w2[o2++] = (uint8_t)off;
            }
            memcpy(w2 + o2, w + p + 2, 10 + rdlen);
            o2 += 10 + rdlen;
            p += 12 + rdlen;
        }
        memcpy(w2 + o2, w + p, 11); o2 += 11;
        int ol = dnstt_extract_downstream(w2, o2, "ns2.embeng.biz.id",
                                          modes[m], out, sizeof out);
        char msg[128];
        snprintf(msg, sizeof msg,
                 "%s owner campuran pointer/nama penuh/pointer suffix terdekode",
                 names[m]);
        CHECK(ok && ol >= 700 && memcmp(out, payload, 700) == 0, msg);
        /* case acak pada nama/string payload: huruf dibalik
         * sebagian — base32 case-insensitive, bukan base64 */
        {
            size_t p2 = 12 + qi.question_len;
            int an2 = (w[6] << 8) | w[7];
            for (int i = 0; i < an2; i++) {
                size_t rdlen = ((size_t)w[p2 + 10] << 8) | w[p2 + 11];
                size_t rd = p2 + 12;
                if (modes[m] == DNSTT_MODE_NAPTR) {
                    /* isi string SERVICES+REGEXP saja (byte
                     * panjang string tidak disentuh) */
                    size_t q = rd + 4;
                    for (int si = 0; si < 3; si++) {
                        size_t sl = w[q++];
                        if (si > 0)
                            for (size_t k = 0; k < sl; k++)
                                if (w[q + k] >= 'a' && w[q + k] <= 'z' &&
                                    ((q + k) & 1))
                                    w[q + k] -= 32;
                        q += sl;
                    }
                } else {
                    size_t q = rd + (modes[m] == DNSTT_MODE_MX ? 2 : 6);
                    while (w[q]) {
                        for (int j = 1; j <= w[q]; j++)
                            if (w[q + j] >= 'a' && w[q + j] <= 'z' &&
                                ((q + j) & 1))
                                w[q + j] -= 32;
                        q += 1 + w[q];
                    }
                }
                p2 += 12 + rdlen;
            }
        }
        ol = dnstt_extract_downstream(w, (size_t)wl, "ns2.embeng.biz.id",
                                      modes[m], out, sizeof out);
        snprintf(msg, sizeof msg,
                 "%s payload base32 selamat case-folding acak", names[m]);
        CHECK(ol >= 700 && memcmp(out, payload, 700) == 0, msg);
    }
}

int main(void) {
    test_a_mode();
    test_aaaa_mode();
    test_aaaa_dns64();
    test_null_mode();
    test_dnskey_mode();
    test_svcb_https_mode();
    test_openpgpkey_mode();
    test_ns_mode();
    test_cname_mode();
    test_soa_mode();
    test_uri_mode();
    test_caa_mode();
    test_mx_mode();
    test_ptr_mode();
    test_spf_mode();
    test_minfo_mode();
    test_srv_mode();
    test_px_mode();
    test_mx_srv_light();
    test_mx_srv_wire_strict();
    test_mx_srv_decoder_malformed();
    test_mx_srv_traps();
    test_naptr_traps();
    test_decoder_cursor_variable_rdata();
    test_decoder_cursor_specifics();
    test_decoder_owner_name_case();
    printf(failures ? "ADA KEGAGALAN (%d)\n" : "SEMUA LULUS\n", failures);
    return failures != 0;
}
