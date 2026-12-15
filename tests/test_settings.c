/* Tes pengaturan yang benar-benar berpengaruh ke mesin
 * (permintaan Daniel 2026-12-15: periksa pengaturan berfungsi
 * ke mesin, bukan cuma katanya). Mencakup mekanisme yang belum
 * dites suite lain:
 * - Window pacer: dnstt_enet_set_pace_mult hanya 1/2/4
 *   (plafon pacer client = 240 x pengali QPS per tunnel,
 *   dipasang saat sesi dibuat di dnstt_enet.c).
 * - EDNS0: jepit 512..4096, ukuran OPT di wire query persis
 *   pilihan, keputusan fallback ke 1400.
 * - Jumlah tunnel: dnstt_tunnels_new menjepit 1..7, pick
 *   round-robin melewati tunnel mati.
 * - Mode/QTYPE pilihan UI terparse dan memetakan ke QTYPE
 *   yang benar; nama ngawur ditolak.
 * Decoy (qname/wire), mode roundtrip, server dispatch mode
 * tetap vs auto, pacer AIMD, dan e2e client-server sudah
 * dicakup test_decoy/test_modes/test_server_dns/test_pacer/
 * test_server_e2e. */
#include <stdio.h>
#include <string.h>
#include "../src/dnstt_dns.h"
#include "../src/dnstt_session.h"
#include "../src/dnstt_enet.h"
#include "../src/dnstt_tunnels.h"

static int failures;
#define CHECK(cond, msg) do { \
    if (cond) printf("  OK  %s\n", msg); \
    else { printf("  GAGAL %s\n", msg); failures++; } \
} while (0)

/* Ukuran OPT (class record type 41) dari wire query; 0 = tidak ada. */
static int opt_size_of(const uint8_t *w, int n) {
    if (n < 12) return 0;
    int qd = (w[4] << 8) | w[5];
    int total = qd + ((w[6] << 8) | w[7]) + ((w[8] << 8) | w[9]) +
                ((w[10] << 8) | w[11]);
    int off = 12;
    for (int i = 0; i < qd && off < n; i++) {
        while (off < n) {
            int ln = w[off++];
            if (ln == 0) break;
            if (ln & 0xC0) { off++; break; }
            off += ln;
        }
        off += 4;
    }
    for (int i = qd; i < total && off < n; i++) {
        while (off < n) {
            int ln = w[off++];
            if (ln == 0) break;
            if (ln & 0xC0) { off++; break; }
            off += ln;
        }
        if (off + 10 > n) break;
        int typ = (w[off] << 8) | w[off + 1];
        int cls = (w[off + 2] << 8) | w[off + 3];
        int rdlen = (w[off + 8] << 8) | w[off + 9];
        off += 10 + rdlen;
        if (typ == 41) return cls;
    }
    return 0;
}

int main(void) {
    printf("Window pacer (pengali plafon):\n");
    CHECK(dnstt_enet_set_pace_mult(1) == 0, "pengali 1 diterima");
    CHECK(dnstt_enet_set_pace_mult(2) == 0, "pengali 2 diterima");
    CHECK(dnstt_enet_set_pace_mult(4) == 0, "pengali 4 diterima");
    CHECK(dnstt_enet_set_pace_mult(0) != 0, "pengali 0 ditolak");
    CHECK(dnstt_enet_set_pace_mult(3) != 0, "pengali 3 ditolak");
    CHECK(dnstt_enet_set_pace_mult(5) != 0, "pengali 5 ditolak");
    CHECK(dnstt_enet_set_pace_mult(1) == 0, "pengali dikembalikan ke 1");

    printf("EDNS0:\n");
    CHECK(dnstt_edns_clamp(100) == 512, "jepit bawah 512");
    CHECK(dnstt_edns_clamp(9999) == 4096, "jepit atas 4096");
    CHECK(dnstt_edns_clamp(1400) == 1400, "1400 apa adanya");
    uint8_t wire[512];
    int n = dnstt_build_query_wire_typed_edns(
        0x1234, "abc.ns.example.com", 28, 512, wire, sizeof wire);
    CHECK(n > 0 && opt_size_of(wire, n) == 512, "OPT wire = 512 sesuai pilihan");
    n = dnstt_build_query_wire_typed_edns(
        0x1234, "abc.ns.example.com", 28, 4096, wire, sizeof wire);
    CHECK(n > 0 && opt_size_of(wire, n) == 4096, "OPT wire = 4096 sesuai pilihan");
    /* Fallback: >1400 tanpa respons valid sesudah masa probe. */
    CHECK(dnstt_edns_should_fallback(4096, 0, 1000, 1000 + 4999, 5000) == 0,
          "belum masa probe: belum fallback");
    CHECK(dnstt_edns_should_fallback(4096, 0, 1000, 1000 + 5000, 5000) == 1,
          "tanpa respons valid sesudah probe: fallback ke 1400");
    CHECK(dnstt_edns_should_fallback(4096, 1, 1000, 1000 + 60000, 5000) == 0,
          "sudah ada respons valid: tidak fallback");
    CHECK(dnstt_edns_should_fallback(1400, 0, 1000, 1000 + 60000, 5000) == 0,
          "sudah 1400: tidak fallback lagi");
    CHECK(dnstt_edns_should_fallback(512, 0, 1000, 1000 + 60000, 5000) == 0,
          "pilihan 512: tidak fallback");

    printf("Jumlah tunnel:\n");
    dnstt_tunnels *t1 = dnstt_tunnels_new(1);
    dnstt_tunnels *t2 = dnstt_tunnels_new(2);
    dnstt_tunnels *t7 = dnstt_tunnels_new(7);
    dnstt_tunnels *t0 = dnstt_tunnels_new(0);
    dnstt_tunnels *t99 = dnstt_tunnels_new(99);
    CHECK(t1 && dnstt_tunnels_count(t1) == 1, "1 tunnel");
    CHECK(t2 && dnstt_tunnels_count(t2) == 2, "2 tunnel (bawaan)");
    CHECK(t7 && dnstt_tunnels_count(t7) == 7, "7 tunnel");
    CHECK(t0 && dnstt_tunnels_count(t0) == 1, "0 dijepit ke 1");
    CHECK(t99 && dnstt_tunnels_count(t99) == DNSTT_TUNNELS_MAX,
          "99 dijepit ke maks 7");
    /* Round-robin melewati yang mati (set NULL = mati). */
    dnstt_tunnels_set(t7, 0, NULL);
    int seen[7] = {0};
    for (int i = 0; i < 12; i++) {
        int idx = dnstt_tunnels_pick(t7);
        if (idx >= 0 && idx < 7) seen[idx]++;
    }
    CHECK(seen[0] == 0 && seen[1] > 0 && seen[6] > 0,
          "pick round-robin melewati tunnel mati");
    dnstt_tunnels_free(t1); dnstt_tunnels_free(t2);
    dnstt_tunnels_free(t7); dnstt_tunnels_free(t0);
    dnstt_tunnels_free(t99);

    printf("Mode/QTYPE pilihan UI:\n");
    static const struct { const char *name; int qtype; } MODES[] = {
        {"txt", 16}, {"aaaa", 28}, {"https", 65}, {"openpgpkey", 61},
        {"caa", 257}, {"uri", 256}, {"spf", 99}, {"a", 1},
    };
    for (size_t i = 0; i < sizeof MODES / sizeof *MODES; i++) {
        dnstt_mode m;
        char msg[96];
        snprintf(msg, sizeof msg, "mode '%s' terparse -> QTYPE %d",
                 MODES[i].name, MODES[i].qtype);
        CHECK(dnstt_mode_parse(MODES[i].name, &m) == 0 &&
              dnstt_mode_qtype(m) == MODES[i].qtype, msg);
    }
    dnstt_mode m;
    CHECK(dnstt_mode_parse("auto", &m) == 0 && m == DNSTT_MODE_AUTO,
          "mode 'auto' terparse (server mengikuti QTYPE query)");
    CHECK(dnstt_mode_parse("caa-b32", &m) == 0 && m == DNSTT_MODE_CAA_B32,
          "mode 'caa-b32' (CAA lama) terparse");
    CHECK(dnstt_mode_parse("uri-b32", &m) == 0 && m == DNSTT_MODE_URI_B32,
          "mode 'uri-b32' (URI lama) terparse");
    CHECK(dnstt_mode_parse("bogus", &m) != 0, "mode ngawur ditolak");

    if (failures) { printf("%d KEGAGALAN\n", failures); return 1; }
    printf("SEMUA TEST PENGATURAN LULUS\n");
    return 0;
}
