#include <stdio.h>
#include <string.h>
#include <assert.h>
#include "base32.h"
#include "dnstt_dns.h"

static void fixed_rng(uint8_t *buf, size_t n) { for (size_t i = 0; i < n; i++) buf[i] = 0xAB; }
static int collected = 0; static char collected_buf[256];
static void collect(const uint8_t *pkt, size_t n, void *ctx) {
    (void)ctx; memcpy(collected_buf + collected, pkt, n); collected += (int)n;
}

int main(void) {
    /* 1. base32 vektor RFC 4648: "foobar" -> "MZXW6YTBOI" (lowercase, no pad) */
    char enc[64]; uint8_t dec[64];
    int e = base32_encode((const uint8_t *)"foobar", 6, enc, sizeof enc);
    assert(e == 10 && strcmp(enc, "mzxw6ytboi") == 0);
    int d = base32_decode(enc, (size_t)e, dec, sizeof dec);
    assert(d == 6 && memcmp(dec, "foobar", 6) == 0);
    printf("base32: OK (%s)\n", enc);

    /* 2. encode qname: struktur ClientID+padding+len harus bisa dibongkar lagi */
    dnstt_client_id cid = {{1,2,3,4,5,6,7,8}};
    char qname[DNSTT_QNAME_MAX];
    const char *pkt = "supercalifragilisticexpialidocious";
    int q = dnstt_encode_qname(&cid, (const uint8_t *)pkt, strlen(pkt), "t.example.com", fixed_rng, qname, sizeof qname);
    assert(q > 0);
    const char *suffix = ".t.example.com";
    size_t ql = strlen(qname); assert(ql > strlen(suffix) && strcmp(qname + ql - strlen(suffix), suffix) == 0);
    /* label maks 63 */
    for (const char *p = qname; ; p++) { const char *dot = strchr(p, '.'); size_t l = dot ? (size_t)(dot-p) : strlen(p); assert(l <= 63); if (!dot) break; }
    /* bongkar base32-nya: harus mulai ClientID, lalu 224+3, lalu len, lalu paket */
    char flat[512]; size_t fo = 0;
    for (const char *p = qname; *p && (size_t)(p - qname) < ql - strlen(suffix); p++) if (*p != '.') flat[fo++] = *p;
    uint8_t raw[256]; int r = base32_decode(flat, fo, raw, sizeof raw);
    assert(r > 0 && memcmp(raw, cid.id, 8) == 0 && raw[8] == 224 + 3 && raw[8+1+3] == (uint8_t)strlen(pkt)
           && memcmp(raw + 8+1+3+1, pkt, strlen(pkt)) == 0);
    printf("qname : OK (%s)\n", qname);

    /* 3. query polling kosong: padding harus 224+8, tanpa paket */
    q = dnstt_encode_qname(&cid, NULL, 0, "t.example.com", fixed_rng, qname, sizeof qname);
    assert(q > 0); fo = 0;
    for (const char *p = qname; *p && (size_t)(p - qname) < strlen(qname) - strlen(suffix); p++) if (*p != '.') flat[fo++] = *p;
    r = base32_decode(flat, fo, raw, sizeof raw);
    assert(r == 8 + 1 + 8 && raw[8] == 224 + 8);
    printf("poll  : OK\n");

    /* 4. wire query: header + TXT question + EDNS OPT */
    q = dnstt_encode_qname(&cid, (const uint8_t *)"halo", 4, "t.example.com", fixed_rng, qname, sizeof qname);
    uint8_t wire[1024]; int w = dnstt_build_query_wire(0xBEEF, qname, wire, sizeof wire);
    assert(w > 12 && wire[0] == 0xBE && wire[1] == 0xEF && wire[5] == 1 && wire[11] == 1);
    printf("wire  : OK (%d byte)\n", w);

    /* 5. downstream: payload 2 paket harus terpecah benar */
    uint8_t payload[] = {0,3,'a','b','c', 0,2,'d','e'};
    collected = 0;
    int n = dnstt_decode_downstream(payload, sizeof payload, collect, NULL);
    assert(n == 2 && collected == 5 && memcmp(collected_buf, "abcde", 5) == 0);
    printf("downstream: OK\n");

    /* 6. coalescing upstream: beberapa paket kecil dalam satu
     * qname sebagai [len,paket]* sesudah CID+padding. */
    {
        const uint8_t p1[] = {1, 2, 3}, p2[] = {4, 5}, p3[] = {6, 7, 8, 9};
        const uint8_t *pkts[3] = {p1, p2, p3};
        size_t lens[3] = {sizeof p1, sizeof p2, sizeof p3};
        q = dnstt_encode_qname_multi(&cid, pkts, lens, 3, "t.example.com",
                                     fixed_rng, qname, sizeof qname);
        assert(q > 0);
        fo = 0;
        for (const char *p = qname; *p && (size_t)(p - qname) < strlen(qname) - strlen(suffix); p++)
            if (*p != '.') flat[fo++] = *p;
        r = base32_decode(flat, fo, raw, sizeof raw);
        assert(r == 8 + 1 + 3 + (1 + 3) + (1 + 2) + (1 + 4));
        assert(memcmp(raw, cid.id, 8) == 0 && raw[8] == 224 + 3);
        size_t off = 8 + 1 + 3;
        assert(raw[off] == 3 && memcmp(raw + off + 1, p1, 3) == 0); off += 4;
        assert(raw[off] == 2 && memcmp(raw + off + 1, p2, 2) == 0); off += 3;
        assert(raw[off] == 4 && memcmp(raw + off + 1, p3, 4) == 0);
        printf("coalescing multi-unit: OK\n");
    }

    /* 7. anggaran unit qname: marker mengurangi ruang dan
     * encode yang melewati 255 oktet wire ditolak. */
    {
        size_t plain = dnstt_qname_max_unit_bytes("embeng.biz.id", 0);
        size_t dgram = dnstt_qname_max_unit_bytes("embeng.biz.id", 3);
        size_t legacy_dgram = dnstt_qname_max_unit_bytes("embeng.biz.id", 6);
        assert(plain > dgram && dgram > legacy_dgram);
        static uint8_t big[223];
        memset(big, 0x5a, sizeof big);
        const uint8_t *pkts[1] = {big};
        size_t lens[1] = {sizeof big};
        assert(dnstt_encode_qname_multi(&cid, pkts, lens, 1,
                                        "domain-yang-sangat-panjang.example.co.id",
                                        fixed_rng, qname, sizeof qname) < 0);
        printf("anggaran qname <=255: OK (%zu/%zu/%zu)\n", plain, dgram, legacy_dgram);
    }

    printf("SEMUA TEST LULUS\n");
    return 0;
}
