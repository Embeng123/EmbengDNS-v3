/* Tes query pendamping DNS: pola nama query + framing wire query
 * A + penolakan config tidak valid. Thread pengirim decoy sendiri TIDAK
 * dites di sini (butuh UDP sungguhan — sandbox memblokir UDP; dites di
 * lapangan HP by.U). */
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>
#include "dnstt_dns.h"
#include "dnstt_decoy.h"

static int failures = 0;
#define CHECK(cond, msg) do { if (cond) printf("  OK  %s\n", msg); else { printf("  GAGAL %s\n", msg); failures++; } } while (0)

int main(void) {
    char name[300];

    /* --- Tidak ada domain bawaan mesin: pendamping hanya jalan
     * bila domain diberikan eksplisit (-d). Burst pertama ditunda
     * cukup lama supaya tidak berbarengan fase cek sesudah konek. --- */
    CHECK(DNSTT_DECOY_START_DELAY_S >= 20, "tunda burst awal >= 20 detik");

    /* --- Pola nama decoy: idx%4==0 -> domain polos (titik masuk yang
     * me-redirect), sisanya -> www.domain (tujuan akhir, diutamakan 3:1).
     * Temuan Paulina: byu.id me-redirect ke https://www.byu.id/v2. --- */
    CHECK(dnstt_decoy_qname("byu.id", 0, name, sizeof name) == 0 &&
          !strcmp(name, "byu.id"), "idx 0 -> byu.id (titik masuk)");
    CHECK(dnstt_decoy_qname("byu.id", 1, name, sizeof name) == 0 &&
          !strcmp(name, "www.byu.id"), "idx 1 -> www.byu.id");
    CHECK(dnstt_decoy_qname("byu.id", 2, name, sizeof name) == 0 &&
          !strcmp(name, "www.byu.id"), "idx 2 -> www.byu.id");
    CHECK(dnstt_decoy_qname("byu.id", 3, name, sizeof name) == 0 &&
          !strcmp(name, "www.byu.id"), "idx 3 -> www.byu.id");
    CHECK(dnstt_decoy_qname("byu.id", 4, name, sizeof name) == 0 &&
          !strcmp(name, "byu.id"), "idx 4 -> byu.id lagi");
    CHECK(dnstt_decoy_qname("byu.id", 5, name, sizeof name) == 0 &&
          !strcmp(name, "www.byu.id"), "idx 5 -> www.byu.id");
    CHECK(dnstt_decoy_qname("byu.id", 8, name, sizeof name) == 0 &&
          !strcmp(name, "byu.id"), "idx 8 -> byu.id lagi");
    CHECK(dnstt_decoy_qname("example.org", 0, name, sizeof name) == 0 &&
          !strcmp(name, "example.org"), "domain lain idx 0 -> example.org");
    CHECK(dnstt_decoy_qname("example.org", 1, name, sizeof name) == 0 &&
          !strcmp(name, "www.example.org"), "domain lain idx 1 -> www.example.org");
    CHECK(dnstt_decoy_qname("", 0, name, sizeof name) != 0,
          "domain kosong ditolak");
    CHECK(dnstt_decoy_qname(NULL, 0, name, sizeof name) != 0,
          "domain NULL ditolak");
    CHECK(dnstt_decoy_qname(".byu.id", 0, name, sizeof name) != 0,
          "domain bertitik di depan ditolak");
    CHECK(dnstt_decoy_qname("byu.id", 0, name, 4) != 0,
          "buffer out terlalu kecil ditolak");

    /* --- Framing wire query A untuk byu.id (pakai builder yang sama
     * dengan terowongan): header + qname + QTYPE 1 + QCLASS 1 + OPT. --- */
    uint8_t wire[512];
    int wlen = dnstt_build_query_wire_typed(0x1234, "byu.id", 1, wire, sizeof wire);
    /* 12 header + 8 qname (3 byu, 2 id, 0) + 4 type/class + 11 OPT = 35 */
    CHECK(wlen == 35, "panjang wire query A byu.id = 35 byte");
    CHECK(wire[0] == 0x12 && wire[1] == 0x34, "ID transaksi 0x1234");
    CHECK(wire[2] == 0x01 && wire[3] == 0x00, "flags RD=1");
    CHECK(wire[4] == 0 && wire[5] == 1, "QDCOUNT = 1");
    CHECK(wire[6] == 0 && wire[7] == 0, "ANCOUNT = 0");
    CHECK(wire[10] == 0 && wire[11] == 1, "ARCOUNT = 1 (EDNS OPT)");
    CHECK(wire[12] == 3 && !memcmp(wire + 13, "byu", 3) &&
          wire[16] == 2 && !memcmp(wire + 17, "id", 2) && wire[19] == 0,
          "qname wire = [3]byu[2]id[0]");
    CHECK(wire[20] == 0 && wire[21] == 1, "QTYPE = 1 (A)");
    CHECK(wire[22] == 0 && wire[23] == 1, "QCLASS = 1 (IN)");
    CHECK(wire[24] == 0 && wire[25] == 0 && wire[26] == 41 &&
          wire[27] == 0x05 && wire[28] == 0x78,
          "OPT record (type 41, class 1400)");

    /* Query A www.byu.id: 12 + 12 qname (3 www, 3 byu, 2 id, 0) + 4 + 11 = 39 */
    wlen = dnstt_build_query_wire_typed(0xABCD, "www.byu.id", 1, wire, sizeof wire);
    CHECK(wlen == 39, "panjang wire query A www.byu.id = 39 byte");
    CHECK(wire[0] == 0xAB && wire[1] == 0xCD, "ID transaksi 0xABCD");
    CHECK(wire[12] == 3 && !memcmp(wire + 13, "www", 3) &&
          wire[16] == 3 && !memcmp(wire + 17, "byu", 3) &&
          wire[20] == 2 && !memcmp(wire + 21, "id", 2) && wire[23] == 0,
          "qname wire = [3]www[3]byu[2]id[0]");
    CHECK(wire[24] == 0 && wire[25] == 1, "QTYPE www.byu.id = 1 (A)");

    /* --- dnstt_decoy_start menolak config tidak valid (tanpa spawn
     * thread — thread yang jalan butuh UDP sungguhan, dites lapangan). --- */
    CHECK(dnstt_decoy_start(NULL) != 0, "start config NULL ditolak");
    dnstt_decoy_cfg bad;
    memset(&bad, 0, sizeof bad);
    bad.resolver_len = 16;
    ((struct sockaddr *)&bad.resolver)->sa_family = AF_INET;
    strcpy(bad.domain, "");
    CHECK(dnstt_decoy_start(&bad) != 0, "start domain kosong ditolak");
    strcpy(bad.domain, ".byu.id");
    CHECK(dnstt_decoy_start(&bad) != 0, "start domain bertitik ditolak");
    memset(&bad, 0, sizeof bad);
    strcpy(bad.domain, "byu.id");
    CHECK(dnstt_decoy_start(&bad) != 0, "start tanpa resolver ditolak");

    printf(failures ? "DECOY: %d GAGAL\n" : "DECOY: semua OK\n", failures);
    return failures ? 1 : 0;
}
