#define _POSIX_C_SOURCE 200809L
/* Tes kelaparan datagram #59 (2026-12-11): KCP dibatasi plafon -
 * reserve, datagram memakai cap penuh.
 *
 * Yang diuji:
 *  (limit) rumus batas ENet: reserve = min(16, cap/8),
 *      batas = max(1, cap - reserve).
 *  (i) banjir kiriman KCP saat cap 128 -> total query keluar mentok
 *      di 112 (batas KCP), lalu burst datagram 4 fragmen TETAP
 *      terkirim (112+4 <= 128, slot cadangan bekerja).
 *  (i2) cap kecil (8): KCP mentok di 7, burst 1 fragmen lolos
 *      (7+1 <= 8), burst 2 fragmen DIBUANG utuh (7+2 > 8).
 *  (ii) in_flight tidak pernah melewati cap (max_in_flight <= cap)
 *      selama banjir KCP + burst datagram.
 *  (iv) hysteresis pemotong adaptif (fluktuasi #68 + perbaikan #2):
 *      ciut bila loss >5%, pulih +1 HANYA bila loss <2%, zona mati
 *      2-5% diam, lantai cap 16. Loss = kueri kedaluwarsa dalam
 *      jendela, bukan aljabar sent/recv (rumus lama terbukti buta).
 *  (v) end-to-end blackhole (perbaikan #2): ~112 kueri tanpa jawaban,
 *      tunggu >2 dtk waktu nyata, banjir lagi -> cap HARUS ciut
 *      128 -> 64 dan in_flight mengering. (Lulus juga di kode lama:
 *      blackout total sudah ditangani reset stale borongan.)
 *  (vi) end-to-end lossy-50% (perbaikan #2, kasus diagnosa §5.1):
 *      separuh balasan hilang merata, separuh masuk — cap HARUS
 *      ciut 128 -> 64 dan in_flight mengering. GAGAL pada kode lama.
 *  (vii) TIMER DICABUT (regresi #74 §7 #2): tanpa kiriman baru
 *      selama jendela timer, cap HARUS TETAP 128 dan window_eval
 *      TIDAK naik; begitu ada kiriman baru, evaluasi jalur kirim
 *      TETAP jalan (cap 128 -> 64, window_eval naik). GAGAL pada
 *      kode lama (timer masih mengevaluasi tanpa kiriman).
 *
 * Tes (i)/(i2)/(ii) white-box: file ini meng-include
 * ../src/dnstt_session.c langsung (bukan lewat $(SRC)) supaya bisa
 * memanggil session_send_packet / session_send_dgram_burst yang
 * statis + membaca in_flight. Karena itu baris kompilasi di Makefile
 * memakai $(filter-out src/dnstt_session.c,$(SRC)).
 * Transport palsu: blackhole — kirim dihitung, jawaban TIDAK PERNAH
 * datang (persis kondisi terowongan macet di #59). dgram_ready
 * dinyalakan manual di tes (tanpa handshake PSK, burst tidak
 * butuh cipher — hanya butuh flag siap); burst hanya menguji
 * gating headroom, bukan enkripsi (itu sudah diuji test_dgram*).
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdint.h>
#include <unistd.h>
#include <pthread.h>
#include <time.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include "../src/dnstt_session.c"

static int fails = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { printf("GAGAL: " __VA_ARGS__); printf("\n"); fails++; } \
} while (0)

/* ================= pasangan ENet buat (iii): output di-drop ================= */
static dnstt_enet_session *g3_c, *g3_s;
static volatile uint32_t g3_drop_until_ms;
static int out3_c(const uint8_t *pkt, size_t len, void *user) {
    (void)user;
    if ((int32_t)(dnstt_now_ms() - g3_drop_until_ms) < 0) return -1; /* gate drop */
    return g3_s ? dnstt_enet_input(g3_s, pkt, len) : -1;
}
static int out3_s(const uint8_t *pkt, size_t len, void *user) {
    (void)user;
    return g3_c ? dnstt_enet_input(g3_c, pkt, len) : -1;
}
static void *g3_srv_main(void *arg) {
    (void)arg;
    uint8_t psk[32]; memset(psk, 0x33, sizeof psk);
    dnstt_enet_handshake(g3_s, psk, dnstt_now_ms() + 30000, NULL);
    return NULL;
}

/* ================= transport blackhole ================= */
static int wire_sends; /* query DNS yang benar-benar keluar */
static pthread_mutex_t wire_mu = PTHREAD_MUTEX_INITIALIZER;
static int tp_send_blackhole(void *ctx, const uint8_t *w, size_t n) {
    (void)ctx; (void)w; (void)n;
    pthread_mutex_lock(&wire_mu);
    wire_sends++;
    pthread_mutex_unlock(&wire_mu);
    return 0;
}
static int tp_recv_blackhole(void *ctx, uint8_t *w, size_t cap, int timeout_ms) {
    (void)ctx; (void)w; (void)cap;
    /* Tidak ada jawaban — tidur selama timeout, lalu 0 (timeout). */
    struct timespec ts = { timeout_ms / 1000, (long)(timeout_ms % 1000) * 1000000L };
    nanosleep(&ts, NULL);
    return 0;
}
/* ================= transport lossy-50% (kehilangan merata) ================= */
/* Separuh kueri dijawab, separuh hilang selamanya — persis kondisi
 * lapangan by.U (balasan hilang merata, bukan blackout total).
 * Kiriman ganjil dijawab, genap hilang. Inilah kasus yang membuat
 * rumus loss lama BUTA (diagnosa #70 §5.1): jawaban tetap masuk
 * teratur, jadi reset stale tidak pernah jalan dan lost aljabar
 * selalu 0 — cap betah di 128 walau 50% balasan hilang. */
static int lossy_sends;
static int lossy_pending; /* jawaban yang menunggu diambil recv */
static int tp_send_lossy(void *ctx, const uint8_t *w, size_t n) {
    (void)ctx; (void)w; (void)n;
    pthread_mutex_lock(&wire_mu);
    wire_sends++;
    lossy_sends++;
    if (lossy_sends % 2 == 1) lossy_pending++; /* ganjil: dijawab */
    pthread_mutex_unlock(&wire_mu);
    return 0;
}
static int tp_recv_lossy(void *ctx, uint8_t *w, size_t cap, int timeout_ms) {
    (void)ctx;
    pthread_mutex_lock(&wire_mu);
    int have = lossy_pending > 0;
    if (have) lossy_pending--;
    pthread_mutex_unlock(&wire_mu);
    if (have) {
        /* Respons DNS tiruan 12 byte (header saja): recv_main
         * menghitungnya sebagai jawaban (in_flight--, pop ring)
         * walau extract-nya gagal — cukup untuk hitungan loss. */
        static const uint8_t resp[12] = { 0x12, 0x34, 0x81, 0x80, 0, 0, 0, 0, 0, 0, 0, 0 };
        if (cap < sizeof resp) return 0;
        memcpy(w, resp, sizeof resp);
        return (int)sizeof resp;
    }
    struct timespec ts = { timeout_ms / 1000, (long)(timeout_ms % 1000) * 1000000L };
    nanosleep(&ts, NULL);
    return 0;
}
static int session_in_flight(dnstt_session *s) {
    pthread_mutex_lock(&s->send_mu);
    int v = s->in_flight;
    pthread_mutex_unlock(&s->send_mu);
    return v;
}
static int session_cap(dnstt_session *s) {
    pthread_mutex_lock(&s->send_mu);
    int v = s->in_flight_cap;
    pthread_mutex_unlock(&s->send_mu);
    return v;
}
/* Satu jendela loss sintetis (white-box, single-threaded): isi
 * sent/loss lalu jalankan in_flight_window_check dengan send_mu
 * terkunci (sesuai kontrak fungsi) — return cap sesudahnya.
 * loss = kueri kedaluwarsa dalam jendela (bukan sent/recv aljabar:
 * rumus lama terbukti buta, diagnosa #70 §5.1). */
static int window_step(dnstt_session *s, int cap, int sent, int lost) {
    pthread_mutex_lock(&s->send_mu);
    s->in_flight_cap = cap; s->in_flight = 0; s->sent_win = sent; s->loss_win_lost = lost;
    in_flight_window_check(s);
    int out = s->in_flight_cap;
    pthread_mutex_unlock(&s->send_mu);
    return out;
}

int main(void) {
    /* ---------- (limit) rumus batas ENet ---------- */
    CHECK(dnstt_enet_in_flight_limit(128) == 112, "limit(128) harus 112, dapat %d",
          dnstt_enet_in_flight_limit(128));
    CHECK(dnstt_enet_in_flight_limit(64) == 48, "limit(64) harus 48, dapat %d",
          dnstt_enet_in_flight_limit(64));
    CHECK(dnstt_enet_in_flight_limit(16) == 12, "limit(16) harus 12, dapat %d",
          dnstt_enet_in_flight_limit(16));
    CHECK(dnstt_enet_in_flight_limit(9) == 5, "limit(9) harus 5, dapat %d",
          dnstt_enet_in_flight_limit(9));
    CHECK(dnstt_enet_in_flight_limit(8) == 4, "limit(8) harus 4, dapat %d",
          dnstt_enet_in_flight_limit(8));
    CHECK(dnstt_enet_in_flight_limit(2) == 1, "limit(2) harus 1, dapat %d",
          dnstt_enet_in_flight_limit(2));
    CHECK(dnstt_enet_in_flight_limit(1) == 1, "limit(1) harus 1, dapat %d",
          dnstt_enet_in_flight_limit(1));
    /* Cadangan burst prioritas (2026-12-12): burst biasa cap-cadangan
     * (cap/4 dijepit 4..16), prioritas cap penuh. */
    CHECK(dnstt_dgram_burst_limit(128, 0) == 112 &&
          dnstt_dgram_burst_limit(128, 1) == 128 &&
          dnstt_dgram_burst_limit(64, 0) == 48 &&
          dnstt_dgram_burst_limit(16, 0) == 12 &&
          dnstt_dgram_burst_limit(16, 1) == 16,
          "burst_limit cadangan prioritas salah");
    printf("limit: OK (128->112, 64->48, 16->12, 9->5, 8->4, 2->1, 1->1)\n");

    dnstt_dns_transport tp = { NULL, tp_send_blackhole, tp_recv_blackhole };
    static const uint8_t kcp_pkt[] = "hello-kcp";

    /* ---------- (i)+(ii) cap 128: banjir KCP, lalu burst datagram ---------- */
    dnstt_session *s = dnstt_session_new(&tp, "t.example.com", 140);
    CHECK(s != NULL, "sesi 1 gagal dibuat");
    if (!s) { printf("GAGAL FATAL\n"); return 1; }
    s->dgram_ready = 1; /* tanpa handshake: burst hanya butuh flag siap */
    wire_sends = 0;
    int kcp_ok = 0, kcp_drop = 0;
    for (int i = 0; i < 300; i++) {
        if (session_send_packet(s, kcp_pkt, sizeof kcp_pkt - 1) == 0) kcp_ok++;
        else kcp_drop++;
    }
    /* Poll thread (500 ms) belum sempat jalan: semua kiriman dari loop ini. */
    CHECK(wire_sends == 112, "banjir KCP cap 128: wire harus 112, dapat %d", wire_sends);
    CHECK(kcp_ok == 112 && kcp_drop == 188, "banjir KCP: ok/drop harus 112/188, dapat %d/%d",
          kcp_ok, kcp_drop);
    CHECK(session_in_flight(s) == 112, "in_flight sesudah banjir harus 112, dapat %d",
          session_in_flight(s));
    /* Burst datagram 4 fragmen: 112+4 <= 128 -> HARUS lolos (slot cadangan). */
    uint8_t frags[40];
    memset(frags, 'D', sizeof frags);
    size_t lens4[4] = { 10, 10, 10, 10 };
    int brc = session_send_dgram_burst(s, frags, lens4, 4, 1);
    CHECK(brc == 0, "burst datagram 4 fragmen sesudah banjir KCP harus lolos, rc=%d", brc);
    CHECK(wire_sends == 116, "wire sesudah burst harus 116, dapat %d", wire_sends);
    CHECK(session_in_flight(s) == 116, "in_flight sesudah burst harus 116, dapat %d",
          session_in_flight(s));
    CHECK(dnstt_session_max_in_flight(s) <= 128,
          "max_in_flight tidak boleh > cap 128, dapat %d", dnstt_session_max_in_flight(s));
    printf("banjir-128: OK (KCP mentok 112, burst 4 fragmen lolos, in_flight 116, maks %d)\n",
           dnstt_session_max_in_flight(s));
    dnstt_session_free(s);

    /* ---------- (i2) cap 8: ENet mentok 4 (cadangan 4), burst muat ---------- */
    s = dnstt_session_new(&tp, "t.example.com", 140);
    CHECK(s != NULL, "sesi 2 gagal dibuat");
    if (!s) { printf("GAGAL FATAL\n"); return 1; }
    s->dgram_ready = 1;
    pthread_mutex_lock(&s->send_mu);
    s->in_flight_cap = 8; /* kecilkan plafon sebelum kiriman pertama */
    pthread_mutex_unlock(&s->send_mu);
    wire_sends = 0;
    kcp_ok = 0; kcp_drop = 0;
    for (int i = 0; i < 50; i++) {
        if (session_send_packet(s, kcp_pkt, sizeof kcp_pkt - 1) == 0) kcp_ok++;
        else kcp_drop++;
    }
    CHECK(wire_sends == 4, "banjir ENet cap 8: wire harus 4, dapat %d", wire_sends);
    CHECK(kcp_ok == 4 && kcp_drop == 46, "banjir ENet cap 8: ok/drop harus 4/46, dapat %d/%d",
          kcp_ok, kcp_drop);
    size_t lens1[1] = { 10 };
    brc = session_send_dgram_burst(s, frags, lens1, 1, 1);
    CHECK(brc == 0, "burst 1 fragmen di cap 8 harus lolos (4+1<=8), rc=%d", brc);
    CHECK(wire_sends == 5, "wire sesudah burst-1 harus 5, dapat %d", wire_sends);
    /* Cadangan 4 slot: burst 2 fragmen berikutnya MASIH muat
     * (5+2<=8) — inilah tujuan cadangan diperbesar; burst 2
     * sesudahnya baru dibuang utuh (7+2>8). */
    size_t lens2[2] = { 10, 10 };
    brc = session_send_dgram_burst(s, frags, lens2, 2, 1);
    CHECK(brc == 0, "burst 2 fragmen di cap 8 harus lolos (5+2<=8), rc=%d", brc);
    CHECK(wire_sends == 7, "wire sesudah burst-2 harus 7, dapat %d", wire_sends);
    brc = session_send_dgram_burst(s, frags, lens2, 2, 1);
    CHECK(brc != 0, "burst 2 fragmen berikutnya harus DIBUANG utuh (7+2>8), rc=%d", brc);
    CHECK(wire_sends == 7, "wire sesudah burst yang dibuang harus tetap 7, dapat %d",
          wire_sends);
    CHECK(dnstt_session_max_in_flight(s) <= 8,
          "max_in_flight tidak boleh > cap 8, dapat %d", dnstt_session_max_in_flight(s));
    printf("banjir-8: OK (ENet mentok 4, burst 1+2 lolos, burst berikutnya dibuang utuh, maks %d)\n",
           dnstt_session_max_in_flight(s));
    dnstt_session_free(s);

    /* ---------- (iii) paket ENet yang di-drop tetap sampai utuh ---------- */
    {
        uint8_t psk[32]; memset(psk, 0x33, sizeof psk);
        g3_s = dnstt_enet_new(0x12345678, 200, 1, out3_s, NULL);
        g3_c = dnstt_enet_new(0x12345678, 200, 0, out3_c, NULL);
        CHECK(g3_c && g3_s, "buat pasangan enet gagal");
        pthread_t th3;
        pthread_create(&th3, NULL, g3_srv_main, NULL);
        CHECK(dnstt_enet_handshake(g3_c, psk, dnstt_now_ms() + 30000, NULL) == 0,
              "handshake pasangan enet gagal");
        pthread_join(th3, NULL);
        dnstt_enet_stream *cs = dnstt_enet_open_stream(g3_c);
        dnstt_enet_stream *ss3 = dnstt_enet_accept_stream(g3_s);
        CHECK(cs && ss3, "buka/accept stream pasangan gagal");
        static unsigned char msg[5000], recvbuf[5000];
        for (int i = 0; i < 5000; i++) msg[i] = (unsigned char)(i * 7 + 3);
        g3_drop_until_ms = dnstt_now_ms() + 2000; /* buang output 2 detik */
        CHECK(dnstt_enet_write(cs, msg, sizeof msg) == 0, "tulis 5000 gagal");
        long got = dnstt_enet_read(ss3, recvbuf, sizeof recvbuf);
        int sec_fails = fails;
        CHECK(got == 5000 && memcmp(recvbuf, msg, 5000) == 0,
              "5000 byte sesudah drop 2 detik rusak/hilang (got %ld)", got);
        printf("retransmit: %s (5000 byte utuh sesudah output di-drop 2 detik)\n",
               fails == sec_fails ? "OK" : "ADA YANG GAGAL");
    }

    /* ---------- (iv) hysteresis pemotong adaptif (fluktuasi #68) ---------- */
    /* Ambang naik/turun BERBEDA: ciut bila loss >5%, pulih +1 HANYA
     * bila loss <2%; zona mati 2-5% cap diam. Jendela = 100 kiriman.
     * Loss di sini = kueri kedaluwarsa (perbaikan #2, 2026-12-11),
     * bukan aljabar sent/recv. Lantai cap 16: cap 1 + loss 100%
     * -> 16 (bukan 1). */
    {
        dnstt_session *s4 = dnstt_session_new(&tp, "t.example.com", 140);
        CHECK(s4 != NULL, "sesi 4 gagal dibuat");
        if (s4) {
            int c;
            c = window_step(s4, 64, 100, 3);    /* loss 3%: zona mati */
            CHECK(c == 64, "loss 3%%: cap harus tetap 64, dapat %d", c);
            c = window_step(s4, c, 100, 0);     /* loss 0%: pulih +1 */
            CHECK(c == 65, "loss 0%%: cap harus 65, dapat %d", c);
            c = window_step(s4, c, 100, 2);     /* loss 2% tepat: zona mati */
            CHECK(c == 65, "loss 2%%: cap harus tetap 65, dapat %d", c);
            c = window_step(s4, c, 100, 1);     /* loss 1%: pulih +1 */
            CHECK(c == 66, "loss 1%%: cap harus 66, dapat %d", c);
            c = window_step(s4, c, 100, 6);     /* loss 6%: ciut setengah */
            CHECK(c == 33, "loss 6%%: cap harus 33, dapat %d", c);
            c = window_step(s4, c, 100, 5);     /* loss 5% tepat: zona mati */
            CHECK(c == 33, "loss 5%%: cap harus tetap 33, dapat %d", c);
            c = window_step(s4, 128, 100, 0);   /* plafon: tetap 128 */
            CHECK(c == 128, "cap 128 + loss 0%%: harus tetap 128, dapat %d", c);
            c = window_step(s4, 1, 100, 100);   /* lantai: 1 -> 16, bukan 0/1 */
            CHECK(c == 16, "cap 1 + loss 100%%: harus 16 (lantai), dapat %d", c);
            c = window_step(s4, 17, 100, 100);  /* ciut 17 -> 8 -> lantai 16 */
            CHECK(c == 16, "cap 17 + loss 100%%: harus 16 (lantai), dapat %d", c);
            c = window_step(s4, 33, 100, 100);  /* ciut 33 -> 16, pas lantai */
            CHECK(c == 16, "cap 33 + loss 100%%: harus 16, dapat %d", c);
            printf("hysteresis-pemotong: OK (zona mati 2-5%%, ciut >5%%, pulih <2%%, lantai 16)\n");
            dnstt_session_free(s4);
        }
    }

    /* ---------- (v) cap TURUN saat blackout total (perbaikan #2) ---------- */
    /* End-to-end lawan transport blackhole: ~112 kueri tanpa satu pun
     * jawaban, tunggu >2 detik waktu nyata (poll thread + sweep jalan
     * otomatis), lalu banjir lagi — cap HARUS ciut 128 -> 64 dan
     * in_flight mengering. CATATAN (temuan bukti revert 2026-12-11):
     * tes blackhole ini ternyata LULUS juga pada kode LAMA — reset
     * stale borongan lama sudah menangani blackout TOTAL (in_flight
     * = 0 sesudah 2 detik tanpa jawaban, lalu lost aljabar >5%).
     * Celah sebenarnya adalah kehilangan MERATA (buta total di rumus
     * lama) — itu yang dibuktikan (vi) di bawah, bukan tes ini.
     * Tes ini tetap berguna: memvalidasi jalur sweep baru end-to-end
     * (kedaluwarsa per-kueri membebaskan in_flight + memotong cap).
     */
    {
        dnstt_session *s5 = dnstt_session_new(&tp, "t.example.com", 140);
        CHECK(s5 != NULL, "sesi 5 gagal dibuat");
        if (s5) {
            wire_sends = 0;
            int ok = 0;
            for (int i = 0; i < 300; i++)
                if (session_send_packet(s5, kcp_pkt, sizeof kcp_pkt - 1) == 0) ok++;
            CHECK(ok == 112, "blackhole: banjir pertama harus 112 kiriman, dapat %d", ok);
            CHECK(session_cap(s5) == 128,
                  "blackhole: cap sesudah banjir pertama harus tetap 128, dapat %d",
                  session_cap(s5));
            /* Tunggu >2 detik: sweep poll_main mengedarkan semua kueri
             * banjir pertama (tenggat 2000 ms) -> loss_win_lost naik,
             * in_flight mengering. */
            struct timespec sl = { 2, 600 * 1000000L };
            nanosleep(&sl, NULL);
            CHECK(session_in_flight(s5) <= 4,
                  "blackhole: in_flight harus mengering sesudah >2 dtk tanpa jawaban, dapat %d",
                  session_in_flight(s5));
            /* Banjir kedua: kiriman baru mengisi sent_win sampai 100 ->
             * evaluasi jendela melihat loss_win_lost besar -> cap ciut. */
            int ok2 = 0;
            for (int i = 0; i < 300; i++)
                if (session_send_packet(s5, kcp_pkt, sizeof kcp_pkt - 1) == 0) ok2++;
            int cap2 = session_cap(s5);
            CHECK(cap2 == 64,
                  "blackhole: cap harus ciut 128 -> 64 sesudah loss 100%%, dapat %d (kirim-2 %d)",
                  cap2, ok2);
            /* Tunggu lagi >2 detik: in_flight banjir kedua mengering,
             * cap tetap 64 (tidak ada evaluasi jendela baru — poll
             * berkala jauh di bawah 100 kiriman). */
            nanosleep(&sl, NULL);
            CHECK(session_in_flight(s5) <= 4,
                  "blackhole: in_flight banjir-2 harus mengering, dapat %d",
                  session_in_flight(s5));
            CHECK(session_cap(s5) == 64,
                  "blackhole: cap harus tetap 64, dapat %d", session_cap(s5));
            printf("blackhole-loss: OK (cap 128 -> 64 sesudah 100%% loss, in_flight mengering)\n");
            dnstt_session_free(s5);
        }
    }

    /* ---------- (vi) cap TURUN saat balasan hilang MERATA (perbaikan #2) ---------- */
    /* Kasus yang sebenarnya didiagnosa (§5.1): 50% balasan hilang
     * merata, 50% tetap masuk — jawaban teratur, jadi reset stale
     * lama tidak pernah jalan dan lost aljabar lama selalu 0 (cap
     * betah 128). Dengan pengukur kedaluwarsa per-kueri, kueri yang
     * tak dijawab kedaluwarsa sesudah 2 detik -> loss_win_lost naik
     * -> cap HARUS ciut 128 -> 64 dan in_flight mengering.
     * Pada kode LAMA bagian ini GAGAL di tiga cek sekaligus (cap
     * tetap 128, in_flight macet ~100 karena tak ada yang
     * membebaskannya, banjir-2 nyaris tidak terkirim). */
    {
        dnstt_dns_transport tp_lossy = { NULL, tp_send_lossy, tp_recv_lossy };
        dnstt_session *s6 = dnstt_session_new(&tp_lossy, "t.example.com", 140);
        CHECK(s6 != NULL, "sesi 6 gagal dibuat");
        if (s6) {
            wire_sends = 0; lossy_sends = 0; lossy_pending = 0;
            int ok = 0;
            for (int i = 0; i < 300; i++)
                if (session_send_packet(s6, kcp_pkt, sizeof kcp_pkt - 1) == 0) ok++;
            CHECK(ok > 100, "lossy-50%%: banjir pertama harus >100 kiriman, dapat %d", ok);
            CHECK(session_cap(s6) == 128,
                  "lossy-50%%: cap sesudah banjir pertama harus tetap 128, dapat %d",
                  session_cap(s6));
            /* Tunggu >2 detik: separuh kueri banjir pertama yang tak
             * dijawab kedaluwarsa -> loss_win_lost naik, in_flight
             * mengering. (Batas 6, bukan 4: poll berkala yang masih
             * segar boleh tersisa 1-2.) */
            struct timespec sl = { 2, 600 * 1000000L };
            nanosleep(&sl, NULL);
            CHECK(session_in_flight(s6) <= 6,
                  "lossy-50%%: in_flight harus mengering sesudah >2 dtk, dapat %d",
                  session_in_flight(s6));
            /* Banjir kedua: kiriman baru mengisi sent_win sampai 100 ->
             * evaluasi jendela melihat loss_win_lost besar -> cap ciut. */
            int ok2 = 0;
            for (int i = 0; i < 300; i++)
                if (session_send_packet(s6, kcp_pkt, sizeof kcp_pkt - 1) == 0) ok2++;
            int cap2 = session_cap(s6);
            CHECK(ok2 >= 50, "lossy-50%%: banjir kedua harus >=50 kiriman, dapat %d", ok2);
            CHECK(cap2 == 64,
                  "lossy-50%%: cap harus ciut 128 -> 64 sesudah loss ~50%%, dapat %d (kirim-2 %d)",
                  cap2, ok2);
            nanosleep(&sl, NULL);
            CHECK(session_in_flight(s6) <= 6,
                  "lossy-50%%: in_flight banjir-2 harus mengering, dapat %d",
                  session_in_flight(s6));
            CHECK(session_cap(s6) == 64,
                  "lossy-50%%: cap harus tetap 64, dapat %d", session_cap(s6));
            printf("lossy-50%%-loss: OK (cap 128 -> 64 sesudah loss merata 50%%, in_flight mengering)\n");
            dnstt_session_free(s6);
        }
    }

    /* ---------- (vii) TIMER DICABUT (regresi #74 §7 #2): cap TIDAK turun tanpa kiriman baru ---------- */
    /* Revert sebagian perbaikan #2: evaluasi timer tiap ~2 detik dari
     * poll_main dicabut — evaluasi jendela kembali HANYA saat kirim
     * (perilaku #72 yang terbukti jalan). Skenario lama (cap 128->64
     * tanpa kiriman baru) TIDAK dipakai ulang: perilaku yang
     * diharapkannya justru yang dicabut, jadi skenario itu diganti
     * dua bagian: (a) tanpa kiriman baru selama jendela timer, cap
     * HARUS TETAP 128 dan window_eval_count TIDAK naik; (b) begitu
     * ada kiriman baru (jalur kirim), evaluasi TETAP jalan — cap
     * HARUS ciut 128 -> 64 dan window_eval_count HARUS naik
     * (telemetri dipertahankan). Pada kode LAMA (timer masih ada)
     * bagian (a) GAGAL: timer mengevaluasi dan cap ciut ke 64.
     * Keadaan beku sintetis (white-box) sama seperti skenario lama:
     * in_flight penuh sehingga SEMUA kiriman — termasuk poll
     * poll_main — digerbangi; ring sengaja dikosongkan supaya sweep
     * tidak bisa mengeringkan in_flight selama jendela amatan
     * (bila ring berisi stempel, sweep akan membebaskan slot
     * sesudah 2 detik dan poll lolos — jalur itu sudah diuji
     * (v)/(vi)). Keadaan ini melanggar invarian ring==in_flight
     * dengan sengaja dan hanya dipakai di tes ini. */
    {
        dnstt_session *s7 = dnstt_session_new(&tp, "t.example.com", 140);
        CHECK(s7 != NULL, "sesi 7 gagal dibuat");
        if (s7) {
            /* Biarkan poll_main jalan >2 detik dulu supaya jendela
             * amatan 6 detik mencakup ~3 jadwal timer lama (~2 detik),
             * jauh sebelum fallback EDNS 10 detik. */
            struct timespec sl25 = { 2, 500 * 1000000L };
            nanosleep(&sl25, NULL);
            wire_sends = 0;
            pthread_mutex_lock(&s7->send_mu);
            s7->in_flight = 128;      /* penuh: >= batas KCP 112 */
            s7->in_flight_cap = 128;
            s7->sent_win = 100;       /* jendela penuh */
            s7->loss_win_lost = 50;   /* loss 50% > ambang 5% */
            s7->loss_ring_len = 0;    /* sweep tak bisa mengeringkan */
            s7->loss_ring_head = 0;
            uint32_t eval0 = s7->window_eval_count;
            pthread_mutex_unlock(&s7->send_mu);
            /* (a) Amati cap tiap 100 ms sampai 6 detik: timer sudah
             * dicabut, jadi cap HARUS tetap 128 dan eval TIDAK naik. */
            int cap7 = 128;
            for (int i = 0; i < 60; i++) {
                struct timespec sl = { 0, 100 * 1000000L };
                nanosleep(&sl, NULL);
                cap7 = session_cap(s7);
                if (cap7 != 128) break;
            }
            CHECK(cap7 == 128,
                  "no-timer: cap harus TETAP 128 tanpa kiriman baru, dapat %d",
                  cap7);
            CHECK(wire_sends == 0,
                  "no-timer: tidak boleh ada kiriman baru selama amatan, wire=%d",
                  wire_sends);
            pthread_mutex_lock(&s7->send_mu);
            uint32_t eval_a = s7->window_eval_count;
            pthread_mutex_unlock(&s7->send_mu);
            int wire_a = wire_sends; /* bekukan hitungan bagian (a):
             * bagian (b) memang mengirim, jadi jangan baca wire_sends
             * lagi saat mencetak ringkasan. */
            CHECK(eval_a == eval0,
                  "no-timer: window_eval tidak boleh naik tanpa kiriman (eval %u -> %u)",
                  eval0, eval_a);
            /* (b) Buka gerbang: bebaskan in_flight, lalu satu kiriman
             * lewat jalur kirim (session_send_packet) — evaluasi
             * HARUS jalan: cap 128 -> 64, window_eval naik.
             * (Poll poll_main juga boleh jadi pemicunya; yang
             * diuji adalah evaluasi jalur kirim, bukan siapa
             * pengirimnya.) */
            pthread_mutex_lock(&s7->send_mu);
            s7->in_flight = 0;        /* gerbang terbuka lagi */
            pthread_mutex_unlock(&s7->send_mu);
            (void)session_send_packet(s7, kcp_pkt, sizeof kcp_pkt - 1);
            int cap7b = 128;
            for (int i = 0; i < 50; i++) {
                struct timespec sl = { 0, 100 * 1000000L };
                nanosleep(&sl, NULL);
                cap7b = session_cap(s7);
                if (cap7b == 64) break;
            }
            CHECK(cap7b == 64,
                  "send-eval: cap harus ciut 128 -> 64 sesudah kiriman baru, dapat %d",
                  cap7b);
            pthread_mutex_lock(&s7->send_mu);
            uint32_t eval_b = s7->window_eval_count;
            pthread_mutex_unlock(&s7->send_mu);
            CHECK(eval_b > eval_a,
                  "send-eval: window_eval harus naik saat evaluasi jalur kirim (eval %u -> %u)",
                  eval_a, eval_b);
            if (cap7 == 128 && wire_a == 0 && eval_a == eval0 && cap7b == 64 && eval_b > eval_a)
                printf("no-timer-eval: OK (cap tetap 128 tanpa kiriman, wire=%d, eval %u -> %u; lalu 128 -> 64 + eval naik sesudah kiriman)\n",
                       wire_a, eval0, eval_b);
            else
                printf("no-timer-eval: cap %d -> %d, wire(a)=%d, eval %u -> %u -> %u (lihat GAGAL di atas)\n",
                       cap7, cap7b, wire_a, eval0, eval_a, eval_b);
            dnstt_session_free(s7);
        }
    }

    if (fails) { printf("ADA %d KEGAGALAN\n", fails); return 1; }
    printf("SEMUA TEST LULUS\n");
    return 0;
}
