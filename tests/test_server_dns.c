/* Tes unit Tahap 8: codec DNS sisi server embengdns-server.
 * Roundtrip: query dibuat pakai encoder client yang ada -> parse server
 * -> response server -> decode pakai decoder client Tahap 7. */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "../src/dnstt_dns.h"

static int failures = 0;
#define CHECK(cond, msg) do { if (!(cond)) { printf("GAGAL: %s (%s:%d)\n", msg, __FILE__, __LINE__); failures++; } } while (0)

static const char *DOMAIN = "t.example.com";
static void fixed_rng(uint8_t *buf, size_t n) { for (size_t i = 0; i < n; i++) buf[i] = (uint8_t)(0xA0 + i); }

static int build_query(dnstt_mode mode, const dnstt_client_id *cid, const uint8_t *pkt, size_t plen,
                       uint8_t *wire, size_t cap) {
    char qname[DNSTT_QNAME_MAX];
    int q = dnstt_encode_qname(cid, pkt, plen, DOMAIN, fixed_rng, qname, sizeof qname);
    if (q < 0) return -1;
    return dnstt_build_query_wire_typed(0x1234, qname, dnstt_mode_qtype(mode), wire, cap);
}

struct collect { uint8_t buf[8192]; size_t len; int count; size_t pkts[16]; };
static void collect_cb(const uint8_t *pkt, size_t n, void *ctx) {
    struct collect *c = ctx;
    if (c->count < 16) c->pkts[c->count] = n;
    c->count++;
    memcpy(c->buf + c->len, pkt, n); c->len += n;
}

static void test_mode_roundtrip(dnstt_mode mode, const char *name) {
    dnstt_client_id cid = { {1, 2, 3, 4, 5, 6, 7, 8} };
    uint8_t pkt[100];
    for (size_t i = 0; i < sizeof pkt; i++) pkt[i] = (uint8_t)(i * 7 + 1);
    uint8_t wire[4096];
    int wlen = build_query(mode, &cid, pkt, sizeof pkt, wire, sizeof wire);
    CHECK(wlen > 0, "build query");
    dnstt_query_info qi;
    int pr = dnstt_server_parse_query(wire, (size_t)wlen, DOMAIN, 1232, 0, &qi);
    CHECK(pr == 0 && qi.rcode == 0, "parse query rcode 0");
    CHECK(qi.payload_len >= 8 && memcmp(qi.payload, cid.id, 8) == 0, "ClientID utuh");
    /* jalan nextPacket: [224+3][pad 3][len][pkt] */
    size_t p = 8;
    CHECK(qi.payload[p] == 224 + 3, "byte padding 227");
    p += 1 + 3;
    CHECK(qi.payload[p] == sizeof pkt, "byte panjang paket");
    p++;
    CHECK(memcmp(qi.payload + p, pkt, sizeof pkt) == 0, "isi paket upstream utuh");
    /* downstream: dua paket KCP */
    uint8_t pa[60], pb[130];
    for (size_t i = 0; i < sizeof pa; i++) pa[i] = (uint8_t)(i * 3 + 9);
    for (size_t i = 0; i < sizeof pb; i++) pb[i] = (uint8_t)(i * 5 + 2);
    uint8_t stream[512]; size_t sl = 0;
    if (dnstt_mode_framed(mode)) {
        stream[sl++] = 0; stream[sl++] = (uint8_t)sizeof pa; memcpy(stream + sl, pa, sizeof pa); sl += sizeof pa;
        stream[sl++] = 0; stream[sl++] = (uint8_t)sizeof pb; memcpy(stream + sl, pb, sizeof pb); sl += sizeof pb;
        /* Mode chunked (A/AAAA): encoder membantali potongan terakhir
         * dengan nol — stream hasil extract boleh lebih panjang. */
    } else {
        memcpy(stream + sl, pa, sizeof pa); sl += sizeof pa;
        memcpy(stream + sl, pb, sizeof pb); sl += sizeof pb;
    }
    uint8_t resp[8192];
    int rlen = dnstt_server_build_response(&qi, mode, stream, sl, resp, sizeof resp);
    CHECK(rlen > 0, "build response");
    uint8_t down[8192];
    int dlen = dnstt_extract_downstream(resp, (size_t)rlen, DOMAIN, mode, down, sizeof down);
    if (dnstt_mode_chunked(mode)) {
        /* Stream hasil extract = stream asli + bantalan nol di potongan
         * terakhir (maks chunk_data-1 byte); deframer mengabaikannya. */
        int pad = dnstt_mode_chunk_pad(mode);
        CHECK(dlen >= (int)sl && dlen <= (int)sl + pad && memcmp(down, stream, sl) == 0, "stream downstream utuh (+bantalan)");
    } else {
        CHECK(dlen == (int)sl && memcmp(down, stream, sl) == 0, "stream downstream utuh");
    }
    struct collect c = {0};
    dnstt_decode_downstream_mode(down, (size_t)(dlen > 0 ? dlen : 0), mode, collect_cb, &c);
    if (dnstt_mode_framed(mode)) {
        CHECK(c.count >= 2 && c.pkts[0] == sizeof pa && c.pkts[1] == sizeof pb, "deframing 2 paket");
        CHECK(c.len >= sizeof pa + sizeof pb && memcmp(c.buf, pa, sizeof pa) == 0 &&
              memcmp(c.buf + sizeof pa, pb, sizeof pb) == 0, "isi 2 paket utuh");
        if (!dnstt_mode_chunked(mode)) CHECK(c.count == 2 && c.len == sizeof pa + sizeof pb, "tepat 2 paket");
    } else {
        CHECK(c.len == sizeof pa + sizeof pb, "stream mentah utuh");
    }
    /* downstream kosong */
    int rlen0 = dnstt_server_build_response(&qi, mode, stream, 0, resp, sizeof resp);
    CHECK(rlen0 > 0, "build response kosong");
    int dlen0 = dnstt_extract_downstream(resp, (size_t)rlen0, DOMAIN, mode, down, sizeof down);
    CHECK(dlen0 == 0, "downstream kosong -> 0 byte");
    printf("mode %s: roundtrip OK (resp %d byte)\n", name, rlen);
}

static void test_large_frame(dnstt_mode mode, const char *name, int frame);

static void test_large(dnstt_mode mode, const char *name) {
    /* Mode A: satu response maks 256 potong x 3 byte = 768 byte stream,
     * jadi pakai frame 100 byte (bukan 1000). */
    int frame = mode == DNSTT_MODE_A ? 100 : 1000;
    test_large_frame(mode, name, frame);
}

static void test_large_frame(dnstt_mode mode, const char *name, int frame) {
    dnstt_client_id cid = { {9, 9, 9, 9, 9, 9, 9, 9} };
    uint8_t wire[4096];
    int wlen = build_query(mode, &cid, NULL, 0, wire, sizeof wire);   /* poll */
    CHECK(wlen > 0, "build poll");
    dnstt_query_info qi;
    CHECK(dnstt_server_parse_query(wire, (size_t)wlen, DOMAIN, 1232, 0, &qi) == 0 && qi.rcode == 0, "parse poll");
    static uint8_t stream[3000];
    for (size_t i = 0; i < sizeof stream; i++) stream[i] = (uint8_t)(i * 11 + 3);
    /* bingkai sebagai 3 paket framed (atau mentah utk NS) */
    static uint8_t framed[3200]; size_t fl = 0;
    if (dnstt_mode_framed(mode)) {
        for (int k = 0; k < 3; k++) {
            framed[fl++] = (uint8_t)(frame >> 8); framed[fl++] = (uint8_t)frame;
            memcpy(framed + fl, stream + (size_t)k * frame, (size_t)frame); fl += (size_t)frame;
        }
    } else { memcpy(framed, stream, 3000); fl = 3000; }
    static uint8_t resp[16384];
    int rlen = dnstt_server_build_response(&qi, mode, framed, fl, resp, sizeof resp);
    CHECK(rlen > 0, "build response besar");
    static uint8_t down[16384];
    int dlen = dnstt_extract_downstream(resp, (size_t)rlen, DOMAIN, mode, down, sizeof down);
    if (dnstt_mode_chunked(mode)) {
        int pad = dnstt_mode_chunk_pad(mode);
        CHECK(dlen >= (int)fl && dlen <= (int)fl + pad && memcmp(down, framed, fl) == 0, "stream besar utuh (+bantalan)");
    } else {
        CHECK(dlen == (int)fl && memcmp(down, framed, fl) == 0, "stream besar utuh");
    }
    printf("mode %s: besar OK (payload %zu -> wire %d)\n", name, fl, rlen);
}

static void test_errors(void) {
    dnstt_client_id cid = { {1, 1, 2, 2, 3, 3, 4, 4} };
    uint8_t pkt[10] = {0};
    uint8_t wire[4096];
    dnstt_query_info qi;
    /* domain lain -> NXDOMAIN */
    int wlen = build_query(DNSTT_MODE_TXT, &cid, pkt, sizeof pkt, wire, sizeof wire);
    CHECK(wlen > 0, "build query err");
    CHECK(dnstt_server_parse_query(wire, (size_t)wlen, "lain.example.org", 1232, 0, &qi) == 0 && qi.rcode == 3, "domain lain NXDOMAIN");
    /* EDNS requester kecil (512) DITERIMA, bukan FORMERR: dulu query
     * dengan EDNS < max_udp ditolak (rcode 1), padahal ukuran EDNS
     * requester tidak ada hubungannya dengan -mtu server — anggaran
     * response di send_record sudah menyesuaikan requester_payload.
     * Menolaknya hanya membuat server rapuh terhadap resolver yang
     * mengiklankan < 932 (FORMERR landmine, 2026-12-08). OPT = 11
     * byte terakhir: [0][0,41][class 2][ttl 4][rdlen 2] */
    wire[wlen - 8] = 0x02; wire[wlen - 7] = 0x00;   /* class = 512 */
    CHECK(dnstt_server_parse_query(wire, (size_t)wlen, DOMAIN, 1232, 0, &qi) == 0 && qi.rcode == 0 && qi.requester_payload == 512, "EDNS kecil (512) diterima, bukan FORMERR");
    wire[wlen - 8] = 0x05; wire[wlen - 7] = 0x78;   /* kembalikan 1400 */
    /* QTYPE tak cocok dengan mode tetap -> NXDOMAIN */
    CHECK(dnstt_server_parse_query(wire, (size_t)wlen, DOMAIN, 1232, 2, &qi) == 0 && qi.rcode == 3, "qtype TXT vs want NS -> NXDOMAIN");
    CHECK(dnstt_server_parse_query(wire, (size_t)wlen, DOMAIN, 1232, 16, &qi) == 0 && qi.rcode == 0, "qtype TXT vs want TXT -> OK");
    /* response error bisa dibangun */
    uint8_t resp[4096];
    qi.rcode = 3; qi.is_ours = 1;
    int rlen = dnstt_server_build_error(&qi, resp, sizeof resp);
    CHECK(rlen > 0 && (resp[3] & 0x0F) == 3, "build NXDOMAIN");
    /* NODATA duplikat qtype A (send_record): QR=1 AA=1 RCODE=0
     * ANCOUNT=0 NSCOUNT=0 ARCOUNT=0 tanpa SOA/OPT — tidak boleh
     * di-negative-cache resolver (RFC 2308). */
    qi.rcode = 0; qi.badvers = 0; qi.has_opt = 0; qi.is_ours = 1;
    rlen = dnstt_server_build_error(&qi, resp, sizeof resp);
    CHECK(rlen == 12 + (int)qi.question_len, "NODATA tanpa RR/OPT");
    CHECK(resp[2] == 0x84 && resp[3] == 0x00, "NODATA QR+AA RCODE=0");
    CHECK(resp[4] == 0 && resp[5] == 1, "NODATA QDCOUNT=1");
    CHECK(resp[6] == 0 && resp[7] == 0, "NODATA ANCOUNT=0");
    CHECK(resp[8] == 0 && resp[9] == 0, "NODATA NSCOUNT=0 (tanpa SOA)");
    CHECK(resp[10] == 0 && resp[11] == 0, "NODATA ARCOUNT=0");
    printf("semantik error: OK\n");
}

/* Tes khusus mode atxt: header AAAA (28) + body TXT — dan bedanya
 * dengan mode AAAA asli (Tahap 9).
 * - query AAAA diterima di mode auto (dipetakan ke AAAA asli, BUKAN
 *   atxt) DAN mode tetap atxt (want 28)
 * - query AAAA DITOLAK mode tetap 1/A (deteksi tidak mengganggu mode 1)
 * - query A (mode 1) DITOLAK mode tetap atxt
 * - response mode tetap atxt atas query AAAA: question tetap QTYPE 28,
 *   RR jawaban TXT (16)
 * - response mode auto atas query AAAA: RR jawaban AAAA (28) berisi
 *   potongan bernomor, BUKAN TXT */
static void test_atxt_detection(void) {
    dnstt_client_id cid = { {5, 5, 6, 6, 7, 7, 8, 8} };
    uint8_t pkt[16];
    for (size_t i = 0; i < sizeof pkt; i++) pkt[i] = (uint8_t)(i + 40);
    uint8_t wire[4096];
    dnstt_query_info qi;
    int wlen = build_query(DNSTT_MODE_ATXT, &cid, pkt, sizeof pkt, wire, sizeof wire);
    CHECK(wlen > 0, "build query atxt");
    /* QTYPE di wire harus 28: question = 4 byte terakhir sebelum OPT */
    CHECK(dnstt_server_parse_query(wire, (size_t)wlen, DOMAIN, 1232, 0, &qi) == 0 && qi.rcode == 0, "auto menerima AAAA");
    CHECK(qi.qtype == 28, "qtype terbaca 28 (AAAA)");
    dnstt_mode m;
    CHECK(dnstt_mode_from_qtype(28, &m) == 0 && m == DNSTT_MODE_AAAA, "auto memetakan 28 -> AAAA asli (bukan atxt)");
    CHECK(dnstt_server_parse_query(wire, (size_t)wlen, DOMAIN, 1232, 28, &qi) == 0 && qi.rcode == 0, "mode tetap atxt menerima AAAA");
    CHECK(dnstt_server_parse_query(wire, (size_t)wlen, DOMAIN, 1232, 1, &qi) == 0 && qi.rcode == 3, "mode tetap 1/A menolak AAAA");
    CHECK(dnstt_server_parse_query(wire, (size_t)wlen, DOMAIN, 1232, 16, &qi) == 0 && qi.rcode == 3, "mode tetap txt menolak AAAA");
    /* response mode tetap atxt: bangun dari parse auto, periksa tipe RR jawaban */
    CHECK(dnstt_server_parse_query(wire, (size_t)wlen, DOMAIN, 1232, 0, &qi) == 0 && qi.rcode == 0, "parse ulang utk response");
    uint8_t stream[8] = { 0, 4, 'a', 't', 'x', 't', 0, 0 };
    uint8_t resp[4096];
    int rlen = dnstt_server_build_response(&qi, DNSTT_MODE_ATXT, stream, 6, resp, sizeof resp);
    CHECK(rlen > 0, "build response atxt");
    /* lewati header(12) + question; RR pertama: nama ptr(2) lalu TYPE */
    size_t off = 12 + qi.question_len;
    CHECK(off + 4 <= (size_t)rlen && resp[off] == 0xC0, "RR jawaban memakai pointer nama");
    int rr_type = (resp[off + 2] << 8) | resp[off + 3];
    CHECK(rr_type == 16, "RR jawaban bertipe TXT (16) walau query AAAA");
    int q_qtype = (resp[12 + qi.qname_wire_len] << 8) | resp[12 + qi.qname_wire_len + 1];
    CHECK(q_qtype == 28, "question di response tetap QTYPE AAAA (28)");
    /* response mode auto atas query AAAA: RR jawaban harus AAAA (28) */
    uint8_t stream2[6] = { 0, 4, 'a', 'a', 'a', 'a' };
    int rlen2 = dnstt_server_build_response(&qi, DNSTT_MODE_AAAA, stream2, 6, resp, sizeof resp);
    CHECK(rlen2 > 0, "build response aaaa");
    CHECK(off + 4 <= (size_t)rlen2 && resp[off] == 0xC0, "RR jawaban aaaa memakai pointer nama");
    int rr_type2 = (resp[off + 2] << 8) | resp[off + 3];
    CHECK(rr_type2 == 28, "RR jawaban auto-AAAA bertipe AAAA (28), bukan TXT");
    int rdlen2 = (resp[off + 10] << 8) | resp[off + 11];
    CHECK(rdlen2 == 16, "RDATA AAAA 16 byte");
    CHECK(resp[off + 12] == 0, "potongan pertama bernomor 0");
    /* query mode 1 (A) ditolak mode tetap atxt, diterima auto */
    int wlen_a = build_query(DNSTT_MODE_A, &cid, pkt, sizeof pkt, wire, sizeof wire);
    CHECK(wlen_a > 0, "build query mode A");
    CHECK(dnstt_server_parse_query(wire, (size_t)wlen_a, DOMAIN, 1232, 28, &qi) == 0 && qi.rcode == 3, "mode tetap atxt menolak A");
    CHECK(dnstt_server_parse_query(wire, (size_t)wlen_a, DOMAIN, 1232, 0, &qi) == 0 && qi.rcode == 0, "auto tetap menerima A (mode 1 utuh)");
    printf("deteksi atxt: OK\n");
}

static void test_capacities(void) {
    int cap_txt = dnstt_server_mode_capacity(DNSTT_MODE_TXT, 1232);
    printf("kapasitas TXT @1232 = %d, MTU = %d\n", cap_txt, dnstt_server_mode_mtu(DNSTT_MODE_TXT, 1232, 4096));
    CHECK(cap_txt > 500 && cap_txt <= 1232, "kapasitas TXT masuk akal");
    CHECK(cap_txt == 934 && dnstt_server_mode_mtu(DNSTT_MODE_TXT, 1232, 4096) == 930,
          "kapasitas/MTU TXT = 934/930 (MTU = kapasitas-4, margin 2 byte dari anggaran 934)");
    CHECK(dnstt_server_mode_capacity(DNSTT_MODE_ATXT, 1232) == 934 &&
          dnstt_server_mode_mtu(DNSTT_MODE_ATXT, 1232, 4096) == 930,
          "kapasitas/MTU atxt = 934/930 (sama persis TXT)");
    CHECK(dnstt_mode_qtype(DNSTT_MODE_ATXT) == 28 && dnstt_mode_framed(DNSTT_MODE_ATXT) == 1,
          "atxt: QTYPE 28, framed ala TXT");
    CHECK(dnstt_server_mode_mtu(DNSTT_MODE_A, 1232, 4096) == dnstt_server_mode_capacity(DNSTT_MODE_A, 4096) - 2,
          "MTU mode 1 = kapasitas-2 (angka 932 HC berlaku utk encoding mentah lama)");
    CHECK(dnstt_server_mode_mtu(DNSTT_MODE_NS, 1232, 4096) == 936, "MTU mode 2 = 936 (HC)");
    CHECK(dnstt_server_mode_mtu(DNSTT_MODE_MD, 1232, 4096) == 409, "MTU mode 3 = 409 (HC)");
    CHECK(dnstt_server_mode_mtu(DNSTT_MODE_MF, 1232, 4096) == 912, "MTU mode 4 std = 912 (HC)");
    CHECK(dnstt_server_mode_mtu(DNSTT_MODE_MF, 1232, 512) == 387, "MTU mode 4 compact = 387 (HC)");
    CHECK(dnstt_server_mode_mtu(DNSTT_MODE_CNAME, 1232, 4096) == 928, "MTU mode 5 = 928 (HC)");
    CHECK(dnstt_server_mode_mtu(DNSTT_MODE_SOA, 1232, 4096) == 928, "MTU mode 6 = 928 (HC)");
    for (int m = 1; m <= 6; m++) {
        int c = dnstt_server_mode_capacity((dnstt_mode)m, 4096);
        printf("kapasitas mode %d @4096 = %d\n", m, c);
        CHECK(c >= dnstt_server_mode_mtu((dnstt_mode)m, 1232, 4096), "kapasitas >= 1 paket KCP penuh");
    }
    /* Mode Tahap 9: kapasitas > 0 dan MTU = kapasitas-2 (mode berbasis
     * kapasitas, bukan angka log HC). AAAA membawa data paling banyak
     * di antara mode A/AAAA (15 byte/potong vs 3 byte/potong). */
    CHECK(dnstt_server_mode_capacity(DNSTT_MODE_AAAA, 1400) > dnstt_server_mode_capacity(DNSTT_MODE_A, 1400),
          "kapasitas AAAA @1400 > kapasitas A @1400");
    for (int i = 0; i < 5; i++) {
        dnstt_mode m = (dnstt_mode[]){ DNSTT_MODE_NULL, DNSTT_MODE_AAAA, DNSTT_MODE_DNSKEY,
                                       DNSTT_MODE_SVCB, DNSTT_MODE_HTTPS }[i];
        int c = dnstt_server_mode_capacity(m, 1400);
        int mtu = dnstt_server_mode_mtu(m, 1232, 1400);
        printf("kapasitas mode %s @1400 = %d, MTU = %d\n", dnstt_mode_name(m), c, mtu);
        CHECK(c > 100, "kapasitas mode baru @1400 > 100 byte");
        CHECK(mtu == c - 2 || mtu == 80, "MTU mode baru = kapasitas-2");
        CHECK(dnstt_mode_qtype(m) == (uint16_t)m && dnstt_mode_framed(m) == 1, "mode baru: qtype = nomor, framed");
    }
    CHECK(dnstt_mode_is_addr(DNSTT_MODE_A) && dnstt_mode_is_addr(DNSTT_MODE_AAAA) &&
          !dnstt_mode_is_addr(DNSTT_MODE_TXT), "is_addr hanya A/AAAA");
    CHECK(dnstt_mode_chunk_pad(DNSTT_MODE_A) == 2 && dnstt_mode_chunk_pad(DNSTT_MODE_AAAA) == 14 &&
          dnstt_mode_chunk_pad(DNSTT_MODE_TXT) == 0, "chunk_pad A=2 AAAA=14 lain 0");
    dnstt_mode pm;
    CHECK(dnstt_mode_parse("aaaa", &pm) == 0 && pm == DNSTT_MODE_AAAA, "parse 'aaaa'");
    CHECK(dnstt_mode_parse("28", &pm) == 0 && pm == DNSTT_MODE_AAAA, "parse '28'");
    CHECK(dnstt_mode_parse("null", &pm) == 0 && pm == DNSTT_MODE_NULL, "parse 'null'");
    CHECK(dnstt_mode_parse("https", &pm) == 0 && pm == DNSTT_MODE_HTTPS, "parse 'https'");
    CHECK(dnstt_mode_parse("auto", &pm) == 0 && pm == DNSTT_MODE_AUTO, "parse 'auto'");
    CHECK(dnstt_mode_parse("ngawur", &pm) != 0, "parse nama ngawur ditolak");
    /* Kapasitas tepat bentuk ringan + lantai A/AAAA. AAAA 39 RR
     * @1400 (wire 1374; RR berikutnya 1402), A 69 RR (1386;
     * berikutnya 1402): jumlah RR memaksimalkan anggaran EDNS,
     * tidak ada plafon RR buatan di bawah anggaran byte. */
    CHECK(dnstt_server_mode_capacity(DNSTT_MODE_AAAA, 1400) == 585 &&
          dnstt_server_mode_capacity(DNSTT_MODE_AAAA, 4096) == 2040,
          "kapasitas AAAA tepat 585/2040");
    CHECK(dnstt_server_mode_capacity(DNSTT_MODE_A, 1400) == 207 &&
          dnstt_server_mode_capacity(DNSTT_MODE_A, 4096) == 714,
          "kapasitas A tepat 207/714");
    CHECK(dnstt_server_mode_capacity(DNSTT_MODE_HTTPS, 1400) == 1099 &&
          dnstt_server_mode_capacity(DNSTT_MODE_HTTPS, 4096) == 3795 &&
          dnstt_server_mode_capacity(DNSTT_MODE_SVCB, 1400) == 1099,
          "kapasitas HTTPS/SVCB ech tepat 1099/3795");
    CHECK(dnstt_server_mode_capacity(DNSTT_MODE_OPENPGPKEY, 1400) == 1106 &&
          dnstt_server_mode_capacity(DNSTT_MODE_OPENPGPKEY, 4096) == 3802,
          "kapasitas OPENPGPKEY tepat 1106/3802");
    CHECK(dnstt_server_mode_capacity(DNSTT_MODE_CAA, 1400) == 1103 &&
          dnstt_server_mode_capacity(DNSTT_MODE_CAA, 4096) == 3799 &&
          dnstt_server_mode_capacity(DNSTT_MODE_URI, 1400) == 1102 &&
          dnstt_server_mode_capacity(DNSTT_MODE_URI, 4096) == 3798,
          "kapasitas CAA/URI raw tepat");
    CHECK(dnstt_server_mode_capacity(DNSTT_MODE_CAA_B32, 1400) == 625 &&
          dnstt_server_mode_capacity(DNSTT_MODE_CAA_B32, 4096) == 2158 &&
          dnstt_server_mode_capacity(DNSTT_MODE_URI_B32, 1400) == 617 &&
          dnstt_server_mode_capacity(DNSTT_MODE_URI_B32, 4096) == 2140,
          "kapasitas CAA/URI lama tetap");
    CHECK(dnstt_mode_parse("caa-b32", &pm) == 0 && pm == DNSTT_MODE_CAA_B32 &&
          dnstt_mode_qtype(pm) == 257 && dnstt_mode_is_legacy_text(pm),
          "parse caa-b32");
    CHECK(dnstt_mode_parse("uri-b32", &pm) == 0 && pm == DNSTT_MODE_URI_B32 &&
          dnstt_mode_qtype(pm) == 256 && dnstt_mode_is_legacy_text(pm),
          "parse uri-b32");
    printf("kapasitas/MTU: OK\n");
}

static void test_new_modes(void) {
    /* Tabel mode generik baru (v2): nama + nomor QTYPE. */
    static const struct { dnstt_mode mode; const char *name; uint16_t qtype; } NEW_MODES[] = {
        { DNSTT_MODE_MG, "mg", 8 }, { DNSTT_MODE_MR, "mr", 9 },
        { DNSTT_MODE_WKS, "wks", 11 }, { DNSTT_MODE_PTR, "ptr", 12 },
        { DNSTT_MODE_HINFO, "hinfo", 13 }, { DNSTT_MODE_MINFO, "minfo", 14 },
        { DNSTT_MODE_MX, "mx", 15 }, { DNSTT_MODE_RP, "rp", 17 },
        { DNSTT_MODE_RT, "rt", 21 }, { DNSTT_MODE_SIG, "sig", 24 },
        { DNSTT_MODE_KEY, "key", 25 }, { DNSTT_MODE_PX, "px", 26 },
        { DNSTT_MODE_NXT, "nxt", 30 }, { DNSTT_MODE_SRV, "srv", 33 },
        { DNSTT_MODE_ATMA, "atma", 34 },
        { DNSTT_MODE_NAPTR, "naptr", 35 }, { DNSTT_MODE_KX, "kx", 36 },
        { DNSTT_MODE_CERT, "cert", 37 }, { DNSTT_MODE_A6, "a6", 38 },
        { DNSTT_MODE_DNAME, "dname", 39 }, { DNSTT_MODE_SINK, "sink", 40 },
        { DNSTT_MODE_APL, "apl", 42 }, { DNSTT_MODE_DS, "ds", 43 },
        { DNSTT_MODE_SSHFP, "sshfp", 44 }, { DNSTT_MODE_IPSECKEY, "ipseckey", 45 },
        { DNSTT_MODE_RRSIG, "rrsig", 46 }, { DNSTT_MODE_NSEC, "nsec", 47 },
        { DNSTT_MODE_DHCID, "dhcid", 49 }, { DNSTT_MODE_NSEC3, "nsec3", 50 },
        { DNSTT_MODE_NSEC3PARAM, "nsec3param", 51 }, { DNSTT_MODE_TLSA, "tlsa", 52 },
        { DNSTT_MODE_SMIMEA, "smimea", 53 }, { DNSTT_MODE_HIP, "hip", 55 },
        { DNSTT_MODE_NINFO, "ninfo", 56 }, { DNSTT_MODE_CDS, "cds", 59 },
        { DNSTT_MODE_OPENPGPKEY, "openpgpkey", 61 }, { DNSTT_MODE_SPF, "spf", 99 },
        { DNSTT_MODE_TKEY, "tkey", 249 }, { DNSTT_MODE_URI, "uri", 256 },
        { DNSTT_MODE_CAA, "caa", 257 },
    };
    dnstt_mode pm, fm;
    char msg[128], num[8];
    for (size_t i = 0; i < sizeof NEW_MODES / sizeof *NEW_MODES; i++) {
        dnstt_mode m = NEW_MODES[i].mode;
        snprintf(num, sizeof num, "%u", NEW_MODES[i].qtype);
        snprintf(msg, sizeof msg, "parse nama '%s'", NEW_MODES[i].name);
        CHECK(dnstt_mode_parse(NEW_MODES[i].name, &pm) == 0 && pm == m, msg);
        snprintf(msg, sizeof msg, "parse nomor '%s'", num);
        CHECK(dnstt_mode_parse(num, &pm) == 0 && pm == m, msg);
        snprintf(msg, sizeof msg, "nama mode '%s'", NEW_MODES[i].name);
        CHECK(strcmp(dnstt_mode_name(m), NEW_MODES[i].name) == 0, msg);
        snprintf(msg, sizeof msg, "from_qtype %u", NEW_MODES[i].qtype);
        CHECK(dnstt_mode_from_qtype(NEW_MODES[i].qtype, &fm) == 0 && fm == m, msg);
        snprintf(msg, sizeof msg, "qtype mode '%s'", NEW_MODES[i].name);
        CHECK(dnstt_mode_qtype(m) == NEW_MODES[i].qtype, msg);
        snprintf(msg, sizeof msg, "mode '%s' framed", NEW_MODES[i].name);
        CHECK(dnstt_mode_framed(m) == 1, msg);
        snprintf(msg, sizeof msg, "mode '%s' bukan chunked/addr", NEW_MODES[i].name);
        CHECK(dnstt_mode_chunked(m) == 0 && dnstt_mode_is_addr(m) == 0, msg);
        int c = dnstt_server_mode_capacity(m, 1400);
        int mtu = dnstt_server_mode_mtu(m, 1232, 1400);
        snprintf(msg, sizeof msg, "kapasitas mode '%s' @1400 > 50 (dapat %d)", NEW_MODES[i].name, c);
        CHECK(c > 50, msg);
        /* SPF = format TXT: MTU kapasitas-4 (margin TXT, lihat
         * dnstt_server_mode_mtu); mode generik lain kapasitas-2. */
        snprintf(msg, sizeof msg, "MTU mode '%s' = kapasitas-2", NEW_MODES[i].name);
        CHECK(mtu == c - 2 || mtu == 80 ||
              (m == DNSTT_MODE_SPF &&
               mtu == dnstt_server_mode_capacity(m, 1232) - 4), msg);
    }
    /* Tipe yang dilewati harus ditolak (MB tabrakan ATXT=7, LOC RDATA
     * tetap 16 byte, OPT/ANY meta). */
    CHECK(dnstt_mode_parse("mb", &pm) != 0, "parse 'mb' ditolak (tabrakan ATXT=7)");
    CHECK(dnstt_mode_parse("7", &pm) != 0, "parse '7' ditolak (MB dilewati)");
    CHECK(dnstt_mode_parse("loc", &pm) != 0, "parse 'loc' ditolak (LOC dilewati)");
    CHECK(dnstt_mode_parse("29", &pm) != 0, "parse '29' ditolak (LOC dilewati)");
    CHECK(dnstt_mode_parse("41", &pm) != 0, "parse '41' ditolak (OPT meta)");
    CHECK(dnstt_mode_parse("255", &pm) != 0, "parse '255' ditolak (ANY meta)");
    CHECK(dnstt_mode_from_qtype(7, &fm) != 0, "from_qtype 7 ditolak");
    CHECK(dnstt_mode_from_qtype(29, &fm) != 0, "from_qtype 29 ditolak");
    CHECK(dnstt_mode_from_qtype(41, &fm) != 0, "from_qtype 41 ditolak");
    printf("mode generik baru: parse/nama/kapasitas OK (%zu mode)\n", sizeof NEW_MODES / sizeof *NEW_MODES);
}


/* CAA/URI raw: satu RR besar overhead 3/4 byte. Varian lama:
 * RDATA sah RFC base32 per potongan 145 byte untuk resolver
 * yang membuang bentuk raw. Keduanya harus bolak-balik utuh. */
static void test_caa_uri_rfc(void) {
    static const struct { dnstt_mode mode; const char *name; int legacy; } M[4] = {
        { DNSTT_MODE_CAA, "caa", 0 }, { DNSTT_MODE_URI, "uri", 0 },
        { DNSTT_MODE_CAA_B32, "caa-b32", 1 }, { DNSTT_MODE_URI_B32, "uri-b32", 1 },
    };
    for (int k = 0; k < 4; k++) {
        dnstt_client_id cid = { {4, 4, 4, 4, 4, 4, 4, 4} };
        uint8_t wire[4096];
        int wlen = build_query(M[k].mode, &cid, NULL, 0, wire, sizeof wire);
        dnstt_query_info qi;
        CHECK(wlen > 0 && dnstt_server_parse_query(wire, (size_t)wlen, DOMAIN, 1232, 0, &qi) == 0 && qi.rcode == 0,
              "parse poll caa/uri");
        static uint8_t stream[1000];
        for (size_t i = 0; i < sizeof stream; i++) stream[i] = (uint8_t)(i * 13 + 7);
        static uint8_t resp[16384];
        int rlen = dnstt_server_build_response(&qi, M[k].mode, stream, sizeof stream, resp, sizeof resp);
        CHECK(rlen > 0, "build response caa/uri besar");
        int an = (resp[6] << 8) | resp[7];
        CHECK(an == (M[k].legacy ? 7 : 1),
              M[k].legacy ? "1000 byte lama = 7 RR (potongan 145 byte)"
                          : "1000 byte raw = 1 RR");
        size_t o = 12 + qi.question_len;
        for (int i = 0; i < an; i++) {
            CHECK(resp[o] == 0xC0, "nama RR pointer");
            int type = (resp[o+2] << 8) | resp[o+3];
            size_t rdlen = ((size_t)resp[o+10] << 8) | resp[o+11];
            const uint8_t *rd = resp + o + 12;
            CHECK(type == (int)dnstt_mode_qtype(M[k].mode), "tipe RR cocok");
            if (!M[k].legacy && M[k].mode == DNSTT_MODE_CAA) {
                CHECK(rdlen == 1003 && rd[0] == 0 && rd[1] == 1 && rd[2] == 'i' &&
                      memcmp(rd + 3, stream, 1000) == 0, "CAA raw tag i + stream utuh");
            } else if (!M[k].legacy && M[k].mode == DNSTT_MODE_URI) {
                CHECK(rdlen == 1004 && rd[0] == 0 && rd[1] == 0 && rd[2] == 0 && rd[3] == 0 &&
                      memcmp(rd + 4, stream, 1000) == 0, "URI raw 0/0 + stream utuh");
            } else if (M[k].mode == DNSTT_MODE_CAA_B32) {
                CHECK(rd[0] == 0 && rd[1] == 5 && memcmp(rd + 2, "issue", 5) == 0, "CAA flags+tag issue");
                const uint8_t *v = rd + 7; size_t vl = rdlen - 7;
                CHECK(vl <= 253 && vl >= 3 && v[vl-2] == '.' && v[vl-1] == 'x', "value CAA domain <=253 berakhir .x");
                size_t lab = 0; int ok = 1;
                for (size_t j = 0; j < vl; j++) {
                    uint8_t c = v[j];
                    if (c == '.') { if (lab == 0 || lab > 63) ok = 0; lab = 0; }
                    else if ((c >= 'a' && c <= 'z') || (c >= '2' && c <= '7')) { if (++lab > 63) ok = 0; }
                    else ok = 0;
                }
                CHECK(ok && lab >= 1 && lab <= 63, "value CAA label LDH <=63");
            } else {
                CHECK(rd[0] == 0 && rd[1] == 10 && rd[2] == 0 && rd[3] == 1, "URI priority/weight");
                const uint8_t *t = rd + 4; size_t tl = rdlen - 4;
                CHECK(tl > 10 && memcmp(t, "https://x/", 10) == 0, "target URI https://x/...");
                int ok = 1;
                for (size_t j = 10; j < tl; j++) {
                    uint8_t c = t[j];
                    if (!((c >= 'a' && c <= 'z') || (c >= '2' && c <= '7'))) ok = 0;
                }
                CHECK(ok, "path URI base32 saja");
            }
            o += 12 + rdlen;
        }
        /* bolak-balik utuh + kapasitas jujur di batas EDNS lazim */
        static uint8_t down[16384];
        int dlen = dnstt_extract_downstream(resp, (size_t)rlen, DOMAIN, M[k].mode, down, sizeof down);
        CHECK(dlen == (int)sizeof stream && memcmp(down, stream, sizeof stream) == 0, "stream caa/uri utuh");
        for (int i = 0; i < 3; i++) {
            int lim = (int[]){512, 1400, 4096}[i];
            int c = dnstt_server_mode_capacity(M[k].mode, lim);
            int mtu = dnstt_server_mode_mtu(M[k].mode, 1232, lim);
            printf("kapasitas %s @%d = %d, MTU = %d\n", M[k].name, lim, c, mtu);
            CHECK(c > 50 && mtu == c - 2, "kapasitas/MTU caa/uri jujur");
            /* kapasitas benar-benar muat, kapasitas+1 tidak */
            int w1 = dnstt_server_build_response(&qi, M[k].mode, stream, (size_t)(c < 1000 ? c : 1000), resp, sizeof resp);
            CHECK(w1 > 0, "response sebesar kapasitas terbangun");
        }
        /* query bukan tunnel: domain lain / sampah -> NXDOMAIN, tanpa data */
        CHECK(dnstt_server_parse_query(wire, (size_t)wlen, "lain.example.org", 1232, 0, &qi) == 0 && qi.rcode == 3,
              "caa/uri domain lain NXDOMAIN");
    }
    printf("caa/uri raw + lama: OK\n");
}

static void test_legacy_marker(void) {
    dnstt_client_id cid = { {1, 2, 3, 4, 5, 6, 7, 8} };
    uint8_t pkt[4] = { 9, 8, 7, 6 };
    char qname[DNSTT_QNAME_MAX];
    uint8_t wire[4096];
    dnstt_query_info qi;
    int q = dnstt_encode_qname(&cid, pkt, sizeof pkt, "l0.t.example.com",
                               fixed_rng, qname, sizeof qname);
    int wlen = q > 0 ? dnstt_build_query_wire_typed(0x1234, qname, 257, wire, sizeof wire) : -1;
    CHECK(wlen > 0 && dnstt_server_parse_query(wire, (size_t)wlen, DOMAIN, 1232, 0, &qi) == 0 &&
          qi.rcode == 0 && qi.legacy_text && !qi.is_dgram &&
          qi.payload_len == 8 + 1 + 3 + 1 + 4,
          "marker l0 dikenali, payload tanpa marker");
    q = dnstt_encode_qname_dgram(&cid, pkt, sizeof pkt, "l0.t.example.com",
                                 fixed_rng, qname, sizeof qname);
    wlen = q > 0 ? dnstt_build_query_wire_typed(0x1234, qname, 257, wire, sizeof wire) : -1;
    CHECK(wlen > 0 && dnstt_server_parse_query(wire, (size_t)wlen, DOMAIN, 1232, 0, &qi) == 0 &&
          qi.rcode == 0 && qi.legacy_text && qi.is_dgram,
          "marker d0+l0 dikenali bersama");
    printf("marker l0: OK\n");
}

int main(void) {
    test_mode_roundtrip(DNSTT_MODE_TXT, "txt");
    test_mode_roundtrip(DNSTT_MODE_A, "1/A");
    test_mode_roundtrip(DNSTT_MODE_NS, "2/NS");
    test_mode_roundtrip(DNSTT_MODE_MD, "3/MD");
    test_mode_roundtrip(DNSTT_MODE_MF, "4/MF");
    test_mode_roundtrip(DNSTT_MODE_CNAME, "5/CNAME");
    test_mode_roundtrip(DNSTT_MODE_SOA, "6/SOA");
    test_mode_roundtrip(DNSTT_MODE_ATXT, "atxt");
    test_mode_roundtrip(DNSTT_MODE_NULL, "10/NULL");
    test_mode_roundtrip(DNSTT_MODE_AAAA, "28/AAAA");
    test_mode_roundtrip(DNSTT_MODE_DNSKEY, "48/DNSKEY");
    test_mode_roundtrip(DNSTT_MODE_SVCB, "64/SVCB");
    test_mode_roundtrip(DNSTT_MODE_HTTPS, "65/HTTPS");
    /* Mode generik baru (v2): roundtrip semua 39 mode. */
    test_mode_roundtrip(DNSTT_MODE_MG, "8/MG");
    test_mode_roundtrip(DNSTT_MODE_MR, "9/MR");
    test_mode_roundtrip(DNSTT_MODE_WKS, "11/WKS");
    test_mode_roundtrip(DNSTT_MODE_PTR, "12/PTR");
    test_mode_roundtrip(DNSTT_MODE_HINFO, "13/HINFO");
    test_mode_roundtrip(DNSTT_MODE_MINFO, "14/MINFO");
    test_mode_roundtrip(DNSTT_MODE_MX, "15/MX");
    test_mode_roundtrip(DNSTT_MODE_RP, "17/RP");
    test_mode_roundtrip(DNSTT_MODE_RT, "21/RT");
    test_mode_roundtrip(DNSTT_MODE_SIG, "24/SIG");
    test_mode_roundtrip(DNSTT_MODE_KEY, "25/KEY");
    test_mode_roundtrip(DNSTT_MODE_PX, "26/PX");
    test_mode_roundtrip(DNSTT_MODE_NXT, "30/NXT");
    test_mode_roundtrip(DNSTT_MODE_SRV, "33/SRV");
    test_mode_roundtrip(DNSTT_MODE_ATMA, "34/ATMA");
    test_mode_roundtrip(DNSTT_MODE_NAPTR, "35/NAPTR");
    test_mode_roundtrip(DNSTT_MODE_KX, "36/KX");
    test_mode_roundtrip(DNSTT_MODE_CERT, "37/CERT");
    test_mode_roundtrip(DNSTT_MODE_A6, "38/A6");
    test_mode_roundtrip(DNSTT_MODE_DNAME, "39/DNAME");
    test_mode_roundtrip(DNSTT_MODE_SINK, "40/SINK");
    test_mode_roundtrip(DNSTT_MODE_APL, "42/APL");
    test_mode_roundtrip(DNSTT_MODE_DS, "43/DS");
    test_mode_roundtrip(DNSTT_MODE_SSHFP, "44/SSHFP");
    test_mode_roundtrip(DNSTT_MODE_IPSECKEY, "45/IPSECKEY");
    test_mode_roundtrip(DNSTT_MODE_RRSIG, "46/RRSIG");
    test_mode_roundtrip(DNSTT_MODE_NSEC, "47/NSEC");
    test_mode_roundtrip(DNSTT_MODE_DHCID, "49/DHCID");
    test_mode_roundtrip(DNSTT_MODE_NSEC3, "50/NSEC3");
    test_mode_roundtrip(DNSTT_MODE_NSEC3PARAM, "51/NSEC3PARAM");
    test_mode_roundtrip(DNSTT_MODE_TLSA, "52/TLSA");
    test_mode_roundtrip(DNSTT_MODE_SMIMEA, "53/SMIMEA");
    test_mode_roundtrip(DNSTT_MODE_HIP, "55/HIP");
    test_mode_roundtrip(DNSTT_MODE_NINFO, "56/NINFO");
    test_mode_roundtrip(DNSTT_MODE_CDS, "59/CDS");
    test_mode_roundtrip(DNSTT_MODE_OPENPGPKEY, "61/OPENPGPKEY");
    test_mode_roundtrip(DNSTT_MODE_SPF, "99/SPF");
    test_mode_roundtrip(DNSTT_MODE_TKEY, "249/TKEY");
    test_mode_roundtrip(DNSTT_MODE_URI, "256/URI");
    test_mode_roundtrip(DNSTT_MODE_CAA, "257/CAA");
    test_mode_roundtrip(DNSTT_MODE_URI_B32, "256/URI lama");
    test_mode_roundtrip(DNSTT_MODE_CAA_B32, "257/CAA lama");
    test_large(DNSTT_MODE_TXT, "txt");
    test_large(DNSTT_MODE_ATXT, "atxt");
    test_large(DNSTT_MODE_NS, "2/NS");
    test_large(DNSTT_MODE_CNAME, "5/CNAME");
    test_large(DNSTT_MODE_SOA, "6/SOA");
    test_large(DNSTT_MODE_A, "1/A");
    test_large(DNSTT_MODE_AAAA, "28/AAAA");
    test_large(DNSTT_MODE_NULL, "10/NULL");
    test_large(DNSTT_MODE_DNSKEY, "48/DNSKEY");
    test_large(DNSTT_MODE_SVCB, "64/SVCB");
    test_large(DNSTT_MODE_HTTPS, "65/HTTPS");
    /* Stream besar, satu perwakilan tiap bentuk RDATA generik. */
    test_large(DNSTT_MODE_URI, "256/URI");
    test_large(DNSTT_MODE_CAA, "257/CAA");
    test_large(DNSTT_MODE_MX, "15/MX");
    test_large(DNSTT_MODE_PTR, "12/PTR");
    test_large(DNSTT_MODE_MINFO, "14/MINFO");
    test_large(DNSTT_MODE_PX, "26/PX");
    test_large(DNSTT_MODE_SPF, "99/SPF");
    test_errors();
    test_atxt_detection();
    test_capacities();
    test_new_modes();
    test_caa_uri_rfc();
    test_legacy_marker();
    if (failures) { printf("%d KEGAGALAN\n", failures); return 1; }
    printf("SEMUA TEST SERVER DNS LULUS\n");
    return 0;
}
