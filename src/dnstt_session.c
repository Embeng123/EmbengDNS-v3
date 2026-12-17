#define _POSIX_C_SOURCE 200809L
#include "dnstt_session.h"
#include "dnstt_dns.h"
#include "dnstt_dgram.h"
#include "dnstt_udp_relay.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <time.h>
#include <poll.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
struct dnstt_session {
    dnstt_dns_transport tp;
    char domain[256];
    dnstt_client_id cid;
    dnstt_enet_session *ks;
    pthread_t recv_thread, poll_thread;
    int recv_started, poll_started;
    volatile int dead;
    volatile int poll_now;       /* ada paket downstream -> poll segera */
    pthread_mutex_t send_mu;     /* serialisasi send_wire + hitung aktivitas */
    uint32_t last_send_ms;
    uint32_t last_enet_send_ms; /* poll timer ENet: datagram tidak boleh menundanya */
    uint16_t dns_id;
    dnstt_mode mode;
    /* Extra polls ala Tomato Tunnel (perbaikan kecepatan 2026-12-08).
     * Tiap jawaban berisi data memicu 1 query tambahan, jadi banyak
     * query berjalan sekaligus, bukan satu-satu. Penjaga in-flight:
     * batas maks 128; batas dipotong (setengah) hanya bila >5% query
     * dalam satu jendela 100 kiriman tidak terjawab. Semua field di
     * bawah dilindungi send_mu.
     * PENGUKUR LOSS (2026-12-11, perbaikan #2): loss DIUKUR dari
     * kueri yang kedaluwarsa per-kueri (ring stempel kirim di bawah),
     * BUKAN dari aljabar sent/recv — rumus lama
     * (sent-recv-in_flight) terbukti SELALU <= 0 tanpa reset stale,
     * jadi cap tidak pernah turun saat balasan hilang merata
     * (diagnosa #70 §5.1). */
    int in_flight;               /* query terkirim yang belum dijawab */
    int in_flight_cap;           /* batas in-flight saat ini (16..128) */
    int max_in_flight;           /* tertinggi yang tercatat (buat test) */
    uint32_t sent_win;           /* kiriman dalam jendela hitung loss */
    uint32_t loss_win_lost;      /* kueri kedaluwarsa dalam jendela hitung loss */
    int in_flight_clean_streak;  /* jendela bersih beruntun (gerbang cap >128) */
    int id_unmatched_streak;     /* respons beruntun tanpa pasangan DNS ID */
    int id_fifo_mode;            /* resolver menulis ulang DNS ID: akuntansi FIFO */
    uint32_t window_eval_count;  /* jumlah evaluasi jendela (sent_win >= 100);
                                  * telemetri heartbeat — naik tiap kali
                                  * in_flight_window_check benar-benar
                                  * mengevaluasi, dari jalur kirim maupun
                                  * timer poll_main. Di bawah send_mu. */
    /* Ring FIFO stempel kirim (per-kueri): tiap kiriman yang berhasil
     * mendorong dnstt_now_ms(); tiap jawaban masuk mengeluarkan entri
     * TERTUA; sweep poll_main mengeluarkan entri yang lebih tua dari
     * DNSTT_IN_FLIGHT_STALE_MS dan menghitungnya hilang. Bounded 256
     * entri — in_flight <= 128, jadi tidak pernah penuh. Semua operasi
     * di bawah send_mu; panjang ring == in_flight (invarian). */
#define DNSTT_LOSS_RING 512
    struct { uint16_t id; uint32_t sent_ms; } loss_ring[DNSTT_LOSS_RING];
    int loss_ring_len;           /* jumlah entri; array rapat urut kirim */
    uint32_t responses;          /* jawaban DNS yang masuk sejak sesi dibuat */
    /* EDNS 4096 + fallback. edns_size = ukuran OPT yang diiklankan
     * (default 4096). Turun ke 1400 hanya bila probe membuktikan
     * 4096 tidak menghasilkan jawaban valid (lihat poll_main:
     * nol respons = probe pendek, ada respons tapi belum valid =
     * probe panjang supaya jalur lossy tidak dikunci 1400 hanya
     * karena handshake lambat). got_valid = 1 setelah KCP menerima
     * 1 paket valid. */
    int edns_size;
    int edns_got_valid;
    uint32_t edns_probe_start_ms;
    int mtu;                 /* MTU KCP sesi (anggaran fragmen upstream) */
    /* ----- jalur datagram murni v2 ----- */
    uint8_t dgram_key[32];
    int dgram_ready;         /* 1 = kunci ada, cipher up/down hidup */
    dnstt_dgram_cipher *dgram_up, *dgram_down;
    /* Ring DNS id query datagram (one-shot, expiry 30 dtk): jawaban
     * yang id-nya cocok = jalur datagram, selain itu = jalur KCP.
     * Ditulis session_send_dgram*, dibaca recv_main; keduanya di
     * bawah send_mu. */
#define DNSTT_DGRAM_RING 1024
#define DNSTT_DGRAM_RING_EXPIRY_MS 30000
    struct { uint16_t id; uint32_t sent_ms; int used; } dgram_ring[DNSTT_DGRAM_RING];
    int dgram_ring_next;
    /* Peta peer + reassembler downstream (down): dipakai pompa
     * (put) dan recv_main (get/feed); dilindungi dgram_mu. */
    dnstt_dgram_peer_map dgram_peers;
    dnstt_dgram_reasm *dgram_reasm;
    pthread_mutex_t dgram_mu;
    uint32_t dgram_id_next;  /* counter datagram (mulai acak, ++ tiap datagram) */
    /* Sisa byte downstream yang belum jadi satu fragmen utuh
     * (fragmen terpotong antar response, mode mentah maupun framed).
     * Hanya recv_main yang menyentuhnya. */
    uint8_t dgram_hold[8192];
    size_t dgram_hold_len;
    /* Buffer kerja downstream datagram PER SESI. Dulu static
     * bersama: tiap tunnel punya recv_main sendiri, jadi dua sesi
     * bisa saling menimpa plaintext/reassembly/combined. */
    uint8_t dgram_pt[DNSTT_DGRAM_MAX_PLAINTEXT];
    uint8_t dgram_out[DNSTT_DGRAM_MAX_PLAINTEXT + 6];
    uint8_t dgram_dg[DNSTT_DGRAM_MAX_PLAINTEXT + 6];
    uint8_t dgram_combined[16384];
    /* Pompa datagram (satu thread per sesi). */
    pthread_t dgram_thread;
    int dgram_started;
    dnstt_dgram_app_io dgram_io;
    /* Statistik pompa (diagnosa #63): ditulis thread pompa di bawah
     * dgram_mu, dibaca lewat dnstt_session_dgram_pump_stats(). */
    uint64_t dgram_pump_polls;   /* poll terkirim */
    uint64_t dgram_pump_rx;      /* datagram aplikasi diterima */
    uint64_t dgram_pump_eintr;   /* recv gagal EINTR (di-retry, pompa jalan terus) */
    int dgram_pump_exited;       /* 1 = thread pompa sudah keluar */
    int dgram_pump_exit_errno;   /* errno saat keluar (0 = sesi mati normal) */
    /* Datagram yang dibuang pompa (diagnosa #65-LOG2): ditulis thread
     * pompa di bawah dgram_mu, dibaca lewat
     * dnstt_session_dgram_drop_stats() + heartbeat. Supaya
     * `diteruskan` vs `dibaca` vs `dibuang` vs `terkirim` bisa
     * dibandingkan langsung di log berikutnya — pompa tidak boleh
     * membuang diam-diam. */
    uint64_t dgram_drop_parse;    /* parse datagram aplikasi gagal */
    uint64_t dgram_drop_oversize; /* payload > maks / anggaran 0 / fragmen > 255 */
    uint64_t dgram_drop_burst;    /* burst gagal headroom (dibuang utuh) */
    uint64_t dgram_drop_encrypt;  /* enkripsi gagal / malloc gagal */
    uint64_t dgram_drop_notready; /* jalur datagram belum siap saat datagram tiba */
    /* Counter kelas khusus (port tujuan 3478/5349, 2026-12-12):
     * diterima pompa / gugur burst / belum siap. TIDAK pernah
     * tampil di UI/log layar HP: dilaporkan berkala ke server
     * sebagai datagram khusus terenkripsi (tujuan 0.0.0.0:0,
     * lihat DNSTT_DGRAM_COUNTER_*), dibaca Muse dari log VPS.
     * Ditulis thread pompa di bawah dgram_mu. *_sent = nilai
     * terakhir yang berhasil dilaporkan (kirim ulang hanya bila
     * berubah). */
    uint64_t dgram_cls_rx, dgram_cls_burst, dgram_cls_notready;
    uint64_t dgram_cls_sent_rx, dgram_cls_sent_burst, dgram_cls_sent_notready;
    /* Datagram downstream yang lengkap tapi pengirimnya tak dikenal
     * (diagnosa #66): ditulis recv_main (jalur datagram) DAN thread
     * balasan relay — dua thread, jadi akses ATOMIK (bukan dgram_mu).
     * Dibaca heartbeat + dnstt_session_dgram_down_drop_stats(). */
    uint64_t dgram_down_drop_peer;
    /* Jemput instan (Aturan 2): recv_main menaikkan bendera ini +
     * memanggil io.wake sesudah respons datagram berisi data, supaya
     * pompa segera mengirim poll berikutnya tanpa tunggu timer 500 ms.
     * Pompa yang menurunkannya sesudah mengirim poll instan. */
    volatile int dgram_poll_now;
    /* Stream relay untuk fallback (global 443 + per-tujuan):
     * ditulis pompa, dibaca thread balasan relay (relay_thread).
     * relay_dead = 1 bila stream tutup / thread berhenti — semua
     * UDP tetap lewat datagram, fallback tidak aktif. */
    dnstt_enet_stream *relay_st;
    pthread_t relay_thread;
    int relay_started;
    volatile int relay_dead;
    /* Fallback 443 via relay (v2, 2026-12-11, diagnosa #70 §7 #3):
     * bila 1, datagram UDP port 443 dialihkan dari jalur datagram ke
     * stream relay (QUIC ditunelkan di TCP) — disetel Kotlin lewat
     * frame kontrol loopback 0.0.0.0:0 + magic (lihat
     * dgram_handle_app). Hanya thread pompa yang menyentuhnya
     * (dgram_handle_app hanya dipanggil dgram_pump_main), jadi
     * tidak perlu kunci. Counter naik tiap datagram 443 yang
     * dialihkan ke relay; dibaca heartbeat pompa. */
    int dgram_relay_443;
    uint64_t dgram_relay_443_count;
    /* Fallback otomatis per-tujuan (tahap 2 semua-UDP): kunci
     * tujuan IP:port (bukan app_port — aplikasi DNS/QUIC bisa
     * berganti port sumber, kegagalan jalur adalah sifat tujuan).
     * Aturan persis di dgram_fb_* di bawah. Port 53 dikecualikan:
     * DNS sudah punya fallback TCP khusus di Kotlin dan probe Cek
     * ke 1.1.1.1:53 harus tetap menguji datagram murni, bukan
     * diam-diam lewat relay. Dilindungi dgram_mu (pompa menulis
     * kiriman, recv_main menulis balasan datagram, thread relay
     * menulis aktivitas balasan relay). */
#define DNSTT_DGRAM_FB_TABLE 128
    struct {
        uint8_t ip[4];
        uint16_t port;
        int used;
        uint32_t first_unanswered_ms; /* kiriman datagram pertama sejak balasan terakhir */
        uint32_t last_send_ms;
        uint32_t last_activity_ms;
        uint32_t relay_until_ms;      /* hukuman: sebelum ini pakai relay */
        uint32_t penalty_ms;          /* hukuman berikutnya (naik 2x) */
        uint16_t unanswered;          /* datagram terkirim tanpa balasan */
    } dgram_fb[DNSTT_DGRAM_FB_TABLE];
    uint64_t dgram_fb_events;   /* berapa kali masuk hukuman relay */
    uint64_t dgram_fb_relay_pkts; /* paket yang dialihkan ke relay */
    uint64_t dgram_blocked_pkts; uint64_t poll_empty_sent;  /* tujuan terblokir dibuang di pompa */
};
#define DNSTT_EDNS_PROBE_MS 10000  /* nol respons DNS: tunggu selama ini */
#define DNSTT_EDNS_PROBE_RESP_MS 30000 /* ada respons, belum valid: tunggu selama ini */
/* Sinyal hidup ke Kotlin (token netral, tanpa angka): ".h" polos =
 * ada respons DNS apa pun, ".k" = ada segmen KCP valid. Keduanya
 * dikirim pada kejadian pertama TANPA syarat jumlah respons, lalu
 * paling sering tiap DNSTT_SIGNAL_MS — cukup segar untuk fail-fast
 * dan cek terowongan, tanpa membanjiri pipa log. */
#define DNSTT_SIGNAL_MS 5000
#define DNSTT_MAX_IN_FLIGHT 32      /* plafon query berjalan per sesi;
                                      * awal 128, naik hanya sesudah
                                      * jendela loss bersih berulang */
#define DNSTT_IN_FLIGHT_INIT 32
/* Lantai cap 16 (perbaikan #2, 2026-12-11): cap tidak boleh ciut di
 * bawah 16 — 16 pernah jadi nilai cap yang jalan (riwayat
 * "16 -> 64"). Dijepit di AKHIR tiap evaluasi jendela, jadi sesudah
 * evaluasi selalu 16 <= cap <= 128. Tanpa lantai, badai loss 100%
 * bisa memotong cap 128 -> 64 -> 32 -> 16 -> 8 -> 4 -> 2 -> 1 dan
 * menjebak terowongan di throughput nyaris nol. */
#define DNSTT_IN_FLIGHT_FLOOR 16
/* 128 = EKSPERIMEN (2026-12-10, disetujui Paulina): naik dari 64.
 * Alasan: studi HC (09 Des) — HC/DNSTT Go ori TIDAK punya plafon
 * in-flight, bisa naik sampai jendela KCP 512; plafon 64 + pemotong
 * adaptif adalah tersangka utama kelambatan (batas teoritis AAAA di
 * by.U RTT ~130 ms cuma ~2,3 Mbps; dapat 0,84-1,10 Mbps). APK #123
 * (2 pipa + turbo + flush) stabil tapi speed standar ~1 Mbps — plafon
 * 64 kemungkinan yang menahan. Naik ke 128 = batas teoritis ~4,6 Mbps.
 * RISIKO: query/detik naik ~2x; APK #60 dulu membanjiri resolver
 * ~333 query/detik di plafon 64 sampai macet tiap ~90 detik. Tapi
 * pemotong adaptif tetap jalan (loss >5% -> plafon dibagi 2, pulih +1),
 * jadi kalau by.U tidak kuat, plafon turun sendiri. Kalau flap/macet,
 * balik ke 64 (satu baris ini). Riwayat: 16 -> 64 ("biar mentok",
 * 09 Des) -> 128 (eksperimen ini). */
#define DNSTT_LOSS_WINDOW 100        /* kiriman per jendela hitung loss */
#define DNSTT_IN_FLIGHT_STALE_MS 3000 /* lantai: query tak dijawab selama ini = hilang */
/* Stale adaptif RTT: di RTT 2,35 dtk + jitter, ambang tetap 3 dtk
 * menyatakan query sah sebagai hilang, lalu respons telatnya
 * dilaporkan sukses juga (double-count) — loss terbaca >5%
 * permanen, cap in-flight runtuh 128->16 (batas ENet 12, plafon
 * ~5 QPS @RTT2,35) dan AIMD terkunci lantai. Ambang = 2,5x EWMA
 * dijepit 3-8 dtk: query yang benar-benar hilang tetap bebas,
 * yang cuma lambat tidak dihukum dua kali. */
static uint32_t in_flight_stale_ms(dnstt_session *s) {
    double ewma = dnstt_enet_pace_rtt_ewma(s->ks);
    uint32_t stale = DNSTT_IN_FLIGHT_STALE_MS;
    if (ewma > 0) {
        uint32_t adapt = (uint32_t)(ewma * 2.5);
        if (adapt > stale) stale = adapt;
    }
    if (stale > 8000) stale = 8000;
    return stale;
}
static void session_update_response_budget(dnstt_session *s);
static void sys_rng(uint8_t *buf, size_t n) {
    FILE *f = fopen("/dev/urandom", "rb");
    if (f) { size_t r = fread(buf, 1, n, f); fclose(f); if (r == n) return; }
    /* Fallback darurat bila /dev/urandom tak terbaca: xorshift seadanya.
     * Yang penting jangan pernah memakai buffer tak terinisialisasi. */
    uint32_t x = (uint32_t)time(NULL) ^ ((uint32_t)(uintptr_t)buf << 7) ^ 0x9E3779B9u;
    for (size_t i = 0; i < n; i++) { x ^= x << 13; x ^= x >> 17; x ^= x << 5; buf[i] = (uint8_t)(x >> 24); }
}
static uint32_t rand_u32(void) { uint8_t b[4]; sys_rng(b, 4); return (uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24); }
/* Ring stempel kirim: dorong saat kirim berhasil, keluarkan entri
 * tertua saat jawaban masuk. Panggil dengan send_mu terkunci. */
static void loss_ring_push(dnstt_session *s, uint16_t id, uint32_t now_ms) {
    if (s->loss_ring_len >= DNSTT_LOSS_RING) return;
    s->loss_ring[s->loss_ring_len].id = id;
    s->loss_ring[s->loss_ring_len].sent_ms = now_ms;
    s->loss_ring_len++;
}
static void loss_ring_remove(dnstt_session *s, int idx) {
    if (idx < 0 || idx >= s->loss_ring_len) return;
    memmove(&s->loss_ring[idx], &s->loss_ring[idx + 1],
            (size_t)(s->loss_ring_len - idx - 1) * sizeof s->loss_ring[0]);
    s->loss_ring_len--;
}
/* Cocokkan respons dengan query-nya lewat DNS ID. Return RTT ms
 * atau -1 bila tidak ada entri (duplikat/telat sesudah kedaluwarsa/
 * bukan query kita). Panggil dengan send_mu terkunci.
 *
 * REGRESI 2026-12-15 (PR #4): pencocokan ID murni mengasumsikan
 * resolver meneruskan DNS ID apa adanya. Resolver operator yang
 * menulis ulang/menolkan ID membuat SEMUA respons "tidak cocok":
 * in_flight tidak pernah turun kecuali kedaluwarsa 2 dtk, dan
 * pacer hanya menerima laporan loss dari kedaluwarsa tanpa satu
 * pun sukses — QPS runtuh ke lantai agregat, handshake/data
 * kelaparan token, sesi gagal beruntun di lapangan walau e2e
 * lokal (ID utuh) hijau. Obat: 4 respons sah beruntun tanpa
 * pasangan ID = resolver menulis ulang ID, sesi beralih ke
 * akuntansi FIFO lama (respons mengeluarkan entri tertua)
 * sampai ada respons yang ID-nya cocok lagi. Duplikat sesekali
 * di resolver normal tidak mencapai ambang itu. */
static int loss_ring_match(dnstt_session *s, uint16_t id, uint32_t now_ms,
                           int is_response) {
    for (int i = 0; i < s->loss_ring_len; i++) {
        if (s->loss_ring[i].id == id) {
            uint32_t sent = s->loss_ring[i].sent_ms;
            loss_ring_remove(s, i);
            /* Resolver anycast campuran: sebagian node meneruskan
             * ID, sebagian menulis ulang. Satu cocok tidak boleh
             * mereset streak/FIFO (dulu pola M-U-U-U menjaga streak
             * <=3 selamanya, FIFO tidak pernah aktif, in_flight
             * bocor). Luruhkan satu per cocok; FIFO mati hanya
             * bila streak habis. */
            if (s->id_unmatched_streak > 0) s->id_unmatched_streak--;
            if (s->id_unmatched_streak == 0) s->id_fifo_mode = 0;
            return (int)(now_ms - sent);
        }
    }
    if (!is_response) return -1;
    if (++s->id_unmatched_streak >= 4) s->id_fifo_mode = 1;
    if (s->id_fifo_mode && s->loss_ring_len > 0) {
        uint32_t sent = s->loss_ring[0].sent_ms;
        loss_ring_remove(s, 0);
        return (int)(now_ms - sent);
    }
    return -1;
}
/* Evaluasi jendela loss; panggil dengan send_mu terkunci.
 * LOSS DIUKUR DARI KEDALUWARSA PER-KUERI (2026-12-11, perbaikan #2):
 * loss_win_lost = kueri yang melewati tenggat 2000 ms tanpa jawaban
 * (dihitung sweep poll_main), BUKAN aljabar sent/recv — rumus lama
 * (sent-recv-in_flight) SELALU <= 0 tanpa reset stale, jadi cap
 * tidak pernah turun saat balasan hilang merata (diagnosa #70 §5.1).
 * Ambang TETAP: ciut (cap /= 2) bila lost >5% dari sent_win, pulih
 * +1 HANYA bila lost <2%, zona mati 2-5% diam; lantai cap 16. */
static void in_flight_window_check(dnstt_session *s) {
    if (s->sent_win < DNSTT_LOSS_WINDOW) return;
    s->window_eval_count++; /* evaluasi sungguhan (melewati gate 100) */
    int lost = (int)s->loss_win_lost;
    if (lost > (int)s->sent_win) lost = (int)s->sent_win; /* defensif */
    /* PEMOTONG BALIK KE SETELAN LAMA (2026-12-09, tes #91): versi
     * longgar (ambang 15%, potong 3/4, pulih +4) GAGAL di by.U —
     * "makin lemot dan cepet reconnect", login tiap ~1 menit, server
     * nunjukin sesi beku dengan kcp unacked 512/512 + retrans
     * 12–21 ribu. Plafon betah di 64 membanjiri resolver operator.
     * Setelan lama (ambang 5%, potong setengah, pulih +1) yang
     * terbukti stabil di #89 (0,84 Mbps, ping 141 ms).
     * Plafon MAKSIMUM tetap 128.
     * HYSTERESIS (fluktuasi #68, 2026-12-11): ambang naik dan turun
     * BERBEDA — ciut bila loss >5%, pulih +1 HANYA bila loss <2%;
     * zona mati 2–5% cap diam. Dulu pulih +1 di jendela "bersih"
     * apa pun (loss <=5%), jadi cap merangkak naik ke ambang loss
     * lalu runtuh lagi — sawtooth ~2–4 menit, ayunan throughput
     * sampai ~4x (42 -> ~10 KB/dtk/terowongan). Pemulihan sesudah
     * loss reda jadi lebih lambat — diterima, stabil > cepat-sesaat. */
    if (lost * 20 > (int)s->sent_win) {   /* >5% tidak terjawab: ciutkan */
        s->in_flight_cap /= 2;
        s->in_flight_clean_streak = 0;
    } else if (lost * 50 < (int)s->sent_win && s->in_flight_cap < DNSTT_MAX_IN_FLIGHT) {
        /* Loss <2%: pulih +1. Di atas 128 (plafon lama yang
         * terbukti stabil di by.U) naik hanya sesudah 8 jendela
         * bersih beruntun: jalur yang benar-benar sanggup laju
         * tinggi membuktikannya dulu, resolver sempit tidak
         * dibanjiri cap besar. */
        s->in_flight_clean_streak++;
        if (s->in_flight_cap < DNSTT_IN_FLIGHT_INIT ||
            s->in_flight_clean_streak >= 8) {
            s->in_flight_cap += 1;
            if (s->in_flight_cap > DNSTT_IN_FLIGHT_INIT)
                s->in_flight_clean_streak = 0;
        }
    } else {
        s->in_flight_clean_streak = 0;
    }
    /* Jepit akhir tiap evaluasi: lantai 16 (pengganti clamp lama
     * "cap < 1 -> 1" di cabang ciut) + plafon 128. */
    if (s->in_flight_cap < DNSTT_IN_FLIGHT_FLOOR) s->in_flight_cap = DNSTT_IN_FLIGHT_FLOOR;
    if (s->in_flight_cap > DNSTT_MAX_IN_FLIGHT) s->in_flight_cap = DNSTT_MAX_IN_FLIGHT;
    s->sent_win = 0; s->loss_win_lost = 0;
}
/* Slot cadangan datagram (perbaikan kelaparan #59, 2026-12-11):
 * KCP dan datagram berbagi satu jendela in-flight. Dulu KCP kirim
 * tanpa cek plafon, jadi kirim-ulangnya membengkakkan in_flight
 * melewati cap sementara datagram (poll/burst) dibuang bila
 * in_flight >= cap. Sekarang KCP dibatasi di cap - reserve dan
 * datagram memakai cap penuh: in_flight dijamin <= cap dan datagram
 * selalu punya headroom yang tidak bisa dipakai KCP.
 * reserve = cap/4 dijepit 4..16; batas ENet = max(1, cap - reserve).
 * Contoh: cap 128 -> reserve 16, ENet maks 112, datagram maks 128;
 * cap 16 (lantai saat loss) -> reserve 4, ENet maks 12, sehingga
 * burst datagram prioritas 4 fragmen tetap muat. Rumus lama
 * min(16, cap/8) menyisakan cuma 2 slot di cap 16: burst media
 * 3-13 fragmen tidak pernah muat, menunggu 200 ms lalu dibuang
 * utuh — pompa tersumbat dan jitter/loss meledak (2026-12-15).
 * Segmen KCP yang di-drop di sini TIDAK hilang: ikcp mengabaikan
 * return value output callback (semua pemanggil ikcp_output di
 * ikcp_flush membuang hasilnya) dan segmen tetap di snd_buf sampai
 * ter-ACK, jadi KCP mengirimnya ulang belakangan; state=-1 sesudah
 * dead_link (20x kirim-ulang) pun tidak dibaca di mana pun di
 * ikcp.c (hanya ditulis). */
static int dnstt_enet_in_flight_limit(int cap) {
    int reserve = cap / 4;
    if (reserve < 4) reserve = 4;
    if (reserve > 16) reserve = 16;
    int lim = cap - reserve;
    return lim < 1 ? 1 : lim;
}
/* Domain efektif query: varian CAA/URI lama memakai label
 * marker "l0" sebelum domain asli supaya server auto mengirim
 * downstream base32 lama, bukan raw. */
static const char *session_effective_domain(dnstt_session *s, char *buf, size_t cap) {
    if (!dnstt_mode_is_legacy_text(s->mode)) return s->domain;
    if (snprintf(buf, cap, "l0.%s", s->domain) >= (int)cap) return s->domain;
    return buf;
}

static int enet_batch_output(const uint8_t *const *pkts, const size_t *lens,
                             size_t count, void *user);
static void session_update_batch_budget(dnstt_session *s) {
    if (!s || !s->ks) return;
    size_t qname_units = dnstt_qname_max_unit_bytes(
        s->domain, dnstt_mode_is_legacy_text(s->mode) ? 3 : 0);
    size_t mtu_units = s->mtu > 0 ? (size_t)s->mtu + 1 : 1;
    size_t budget = qname_units < mtu_units ? qname_units : mtu_units;
    if (budget == 0) budget = 1; if (budget > 80) budget = 80;
    dnstt_enet_set_batch_output(s->ks, enet_batch_output, budget);
}

/* Kirim beberapa paket yang sudah antre (atau poll kosong bila
 * count=0) sebagai SATU query DNS. Satu query = satu slot
 * in-flight, berapa pun paket di dalamnya. */
static int session_send_packets(dnstt_session *s, const uint8_t *const *pkts,
                                const size_t *lens, size_t count) {
    char domain_buf[280];
    const char *domain = session_effective_domain(s, domain_buf, sizeof domain_buf);
    char qname[DNSTT_QNAME_MAX];
    int q = dnstt_encode_qname_multi(&s->cid, pkts, lens, count, domain,
                                     sys_rng, qname, sizeof qname);
    if (q < 0) return -1;
    uint8_t wire[2048];
    pthread_mutex_lock(&s->send_mu);
    /* Gate ENet: bila jendela sudah penuh sampai batas ENet, JANGAN
     * kirim — return -1 tanpa mengirim dan tanpa menaikkan
     * in_flight (slot di atas batas ini cadangan datagram). Poll
     * kosong ikut kena gate yang sama. */
    if (s->in_flight >= (count == 0 ? s->in_flight_cap : dnstt_enet_in_flight_limit(s->in_flight_cap))) {
        pthread_mutex_unlock(&s->send_mu);
        return -1;
    }
    uint16_t qid = ++s->dns_id;
    int w = dnstt_build_query_wire_typed_edns(qid, qname, dnstt_mode_qtype(s->mode), s->edns_size, wire, sizeof wire);
    int rc = -1;
    if (w > 0) {
        rc = s->tp.send_wire(s->tp.ctx, wire, (size_t)w);
        if (rc == 0) {
            s->last_send_ms = dnstt_now_ms();
            s->last_enet_send_ms = s->last_send_ms; if (count == 0) s->poll_empty_sent++; else { static int naik_q; if (++naik_q <= 20 || naik_q % 20 == 0) { fprintf(stderr, "[naik] query paket=%d len0=%zu total=%d", count, lens[0], naik_q); fputc(10, stderr); } }
            s->in_flight++;
            if (s->in_flight > s->max_in_flight) s->max_in_flight = s->in_flight;
            s->sent_win++;
            loss_ring_push(s, qid, s->last_send_ms);
            in_flight_window_check(s);
        }
    }
    pthread_mutex_unlock(&s->send_mu);
    return rc;
}
static int session_send_packet(dnstt_session *s, const uint8_t *pkt, size_t len) {
    if (!pkt || len == 0) return session_send_packets(s, NULL, NULL, 0);
    const uint8_t *pkts[1] = { pkt };
    size_t lens[1] = { len };
    return session_send_packets(s, pkts, lens, 1);
}
static int enet_batch_output(const uint8_t *const *pkts, const size_t *lens,
                             size_t count, void *user) {
    return session_send_packets((dnstt_session *)user, pkts, lens, count);
}
/* ===== jalur datagram murni v2: kirim =====
 * Satu fragmen = satu query DNS bermarker "d0" (dnstt_encode_qname_dgram).
 * Hitungan in-flight + jendela loss + QTYPE + EDNS SAMA dengan
 * session_send_packet (send_mu yang sama). Batas tambahan: fragmen
 * harus muat dalam satu query (DNSTT_MAX_PACKET 223 byte, jadi
 * plaintext per fragmen dibatasi 223-35=188 walau MTU sesi besar).
 * Ring DNS id dicatat di sini (one-shot, dipakai recv_main). */
static int send_dgram_query_locked(dnstt_session *s, const uint8_t *frag, size_t frag_len) {
    /* send_mu SUDAH terkunci. */
    char domain_buf[280];
    const char *domain = session_effective_domain(s, domain_buf, sizeof domain_buf);
    char qname[DNSTT_QNAME_MAX];
    int q = dnstt_encode_qname_dgram(&s->cid, frag, frag_len, domain, sys_rng, qname, sizeof qname);
    if (q < 0) return -1;
    uint8_t wire[2048];
    uint16_t id = ++s->dns_id;
    int w = dnstt_build_query_wire_typed_edns(id, qname, dnstt_mode_qtype(s->mode), s->edns_size, wire, sizeof wire);
    if (w <= 0) return -1;
    if (s->tp.send_wire(s->tp.ctx, wire, (size_t)w) != 0) return -1;
    s->last_send_ms = dnstt_now_ms();
    s->in_flight++;
    if (s->in_flight > s->max_in_flight) s->max_in_flight = s->in_flight;
    s->sent_win++;
    loss_ring_push(s, id, s->last_send_ms);
    in_flight_window_check(s);
    int slot = s->dgram_ring_next;
    s->dgram_ring[slot].id = id;
    s->dgram_ring[slot].sent_ms = s->last_send_ms;
    s->dgram_ring[slot].used = 1;
    s->dgram_ring_next = (slot + 1) % DNSTT_DGRAM_RING;
    return 0;
}
/* Kirim SATU fragmen (dipakai poll pompa). -1 bila jalur datagram
 * mati / fragmen terlalu besar / in-flight penuh (dibuang, semantik
 * UDP — jangan antre tanpa batas). */
static int session_send_dgram(dnstt_session *s, const uint8_t *fragment, size_t frag_len) {
    if (!s || !s->dgram_ready || !fragment) return -1;
    if (frag_len > DNSTT_MAX_PACKET) return -1;
    pthread_mutex_lock(&s->send_mu);
    int rc = -1;
    if (s->in_flight < s->in_flight_cap)
        rc = send_dgram_query_locked(s, fragment, frag_len);
    pthread_mutex_unlock(&s->send_mu);
    return rc;
}
/* Kirim SEMUA fragmen satu datagram SERENTAK (burst, tanpa tunggu
 * jawaban di antaranya — pola kirim-tunggu-jawaban akan membuat satu
 * paket QUIC 1350 byte butuh ~15 round-trip). frags = fragmen yang
 * sudah dienkripsi, berurutan; frag_lens[i] panjang tiap fragmen.
 * Headroom dicek di bawah send_mu SEBELUM fragmen pertama dikirim:
 * bila in_flight + nfrags > cap, tunggu slot kosong maks ~60 ms,
 * lalu bila tetap tidak cukup BUANG datagram itu UTUH (return -1,
 * tanpa satu pun fragmen terkirim) — jangan biarkan datagram
 * setengah terkirim memenuhi reassembler server dengan sampah yang
 * pasti expire. Konsekuensi: datagram yang butuh fragmen lebih dari
 * cap (128) tidak akan pernah terkirim (mis. >~12 KB di MTU TXT,
 * >~5,7 KB di MTU 80) — itu batas desain, bukan bug.
 * Catatan: all-or-nothing dijamin untuk alasan cap; bila transport
 * (send_wire) gagal di tengah burst, fragmen yang sudah terkirim
 * tetap terkirim (kasus luar biasa: transport rusak). */
/* 60 ms (jitter fix 2026-12-15, dulu 200): menunggu di sini
 * memblokir thread pompa — datagram aplikasi berikutnya dan poll
 * jemput ikut antre di belakangnya (head-of-line), jadi satu burst
 * yang menunggu penuh menambah ~200 ms jitter ke semua paket
 * sesudahnya, padahal paket media yang sudah menunggu >60 ms
 * memang lebih baik dibuang (endpoint kirim ulang / frame basi).
 * Slot in-flight yang akan bebas biasanya bebas dalam hitungan
 * ms (respons tiba terus), jadi 60 ms cukup menangkapnya. */
#define DNSTT_DGRAM_BURST_WAIT_MS 60
/* Cadangan headroom khusus burst kelas prioritas (3478/5349,
 * 2026-12-12): burst biasa (QUIC/DNS latar) dibatasi
 * cap - cadangan, burst prioritas boleh memakai cap penuh,
 * jadi QUIC/KCP latar tidak bisa menghabiskan semua slot lalu
 * burst prioritas gugur sesudah tunggu 200 ms. Cadangan =
 * cap/4 dijepit 4..16 (cap 128 -> biasa maks 112, prioritas 128;
 * cap 64 -> 48/64; cap 16 -> 12/16). KCP sudah dibatasi lebih
 * ketat lagi (cap - min(16,cap/8), lihat dnstt_enet_in_flight_limit).
 * Fungsi murni supaya bisa dites langsung. */
int dnstt_dgram_burst_limit(int cap, int prio) {
    if (prio) return cap * 3 / 4 > 0 ? cap * 3 / 4 : 1;
    /* Fairness TCP (lapangan 2026-12-16: browser QUIC jalan,
     * Telegram stuck, 15805 query datagram/2 mnt): dulu bulk
     * datagram boleh cap-reserve — sama dengan batas ENet —
     * jadi datagram bisa mengambil semua slot yang boleh dipakai
     * TCP, dan datagram bypass pacer total. Kini bulk maks
     * separuh cap; separuh lain dijamin ENet/TCP. Cap lantai 16:
     * bulk 8, burst QUIC 13 fragmen masuk jalur jumbo->relay
     * yang sudah ada, bukan menginjak TCP. */
    int lim = cap / 4;
    return lim < 1 ? 1 : lim;
}
static int session_send_dgram_burst(dnstt_session *s, const uint8_t *frags,
                                    const size_t *frag_lens, int nfrags,
                                    int prio) {
    if (!s || !s->dgram_ready || !frags || !frag_lens || nfrags <= 0) return -1;
    uint32_t deadline = dnstt_now_ms() + DNSTT_DGRAM_BURST_WAIT_MS;
    for (;;) {
        pthread_mutex_lock(&s->send_mu);
        if (s->in_flight + nfrags <=
            dnstt_dgram_burst_limit(s->in_flight_cap, prio)) {
            int rc = 0;
            size_t off = 0;
            for (int i = 0; i < nfrags; i++) {
                if (send_dgram_query_locked(s, frags + off, frag_lens[i]) != 0) { rc = -1; break; }
                off += frag_lens[i];
            }
            pthread_mutex_unlock(&s->send_mu);
            return rc;
        }
        pthread_mutex_unlock(&s->send_mu);
        if ((int32_t)(dnstt_now_ms() - deadline) >= 0) return -1;
        struct timespec ts = { 0, 5 * 1000 * 1000 };
        nanosleep(&ts, NULL);
    }
}
static int enet_output(const uint8_t *pkt, size_t len, void *user) {
    dnstt_session *s = user;
    /* ikcp tidak pernah mengeluarkan paket > MTU kita (< 224 sesuai kapasitas nama). */
    return session_send_packet(s, pkt, len);
}
static dnstt_session *g_reg[16]; static pthread_mutex_t g_reg_mu = PTHREAD_MUTEX_INITIALIZER; static void feed_cb(const uint8_t *pkt, size_t n, void *ctx); struct feed_ctx { dnstt_session *s; int any; int rej; int hard; }; static void reg_add(dnstt_session *s) { pthread_mutex_lock(&g_reg_mu); for (int i = 0; i < 16; i++) if (!g_reg[i]) { g_reg[i] = s; break; } pthread_mutex_unlock(&g_reg_mu); } static void reg_del(dnstt_session *s) { pthread_mutex_lock(&g_reg_mu); for (int i = 0; i < 16; i++) if (g_reg[i] == s) g_reg[i] = NULL; pthread_mutex_unlock(&g_reg_mu); } static int demux_other(dnstt_session *s, const uint8_t *payload, int plen) { int ok = 0; pthread_mutex_lock(&g_reg_mu); for (int i = 0; i < 16 && !ok; i++) { dnstt_session *o = g_reg[i]; if (o && o != s) { struct feed_ctx fc = { o, 0, 0 }; dnstt_decode_downstream_mode(payload, plen, o->mode, feed_cb, &fc); if (fc.any || fc.rej == -4) { o->poll_now = 1; ok = 1; } } } pthread_mutex_unlock(&g_reg_mu); return ok; }
static void feed_cb(const uint8_t *pkt, size_t n, void *ctx) {
    struct feed_ctx *fc = ctx;
    int rc = dnstt_enet_input(fc->s->ks, pkt, n); if (rc == 0) fc->any = 1; else { if (rc == -2 || rc == -3) { fc->hard = rc; fc->rej = rc; } else if (!fc->hard) fc->rej = rc; }
}

/* ===== fallback otomatis per-tujuan datagram -> relay =====
 * Semua UDP aplikasi (tujuan unicast publik, port berapa pun
 * kecuali 53) mulai lewat datagram murni. Bila tujuan IP:port
 * yang sama sudah dikirimi >= DNSTT_DGRAM_FB_MIN_PKTS datagram
 * yang BERHASIL terkirim sebagai burst, rentang sejak kiriman
 * tak-terjawab pertama >= DNSTT_DGRAM_FB_FAIL_MS, dan belum ada
 * satu pun balasan datagram utuh dari tujuan itu, paket
 * BERIKUTNYA (dan semua paket tujuan itu selama masa hukuman)
 * dialihkan ke relay aliran. Paket lama tidak diputar ulang —
 * aplikasi sendiri yang mengirim ulang (DNS/QUIC/game/voice
 * memang begitu), jadi tidak ada antrean/buffer baru.
 * Hysteresis: hukuman awal DNSTT_DGRAM_FB_PENALTY_MS, naik 2x
 * tiap kegagalan beruntun sesudah masa coba, plafon
 * DNSTT_DGRAM_FB_PENALTY_MAX_MS. Balasan datagram telat selama
 * hukuman TIDAK membatalkan hukuman (anti bolak-balik); sesudah
 * hukuman habis paket berikutnya adalah masa coba datagram
 * lagi, dan balasan utuh pada masa coba mereset hukuman ke awal.
 * Balasan relay tidak pernah mereset hitungan/hukuman (hanya
 * membuktikan relay). Relay mati/tidak terpasang = tidak masuk
 * hukuman dan tidak dibuang: tetap datagram. Tujuan terblokir
 * (private/multicast/port 0/dst.) dibuang di pompa SEBELUM
 * fallback dinilai, jadi tidak pernah memicu relay; server juga
 * memblokir kedua jalur. Port 53 dikecualikan (fallback DNS
 * khusus + probe Cek, lihat field dgram_fb).
 * Ambang 4 paket + 4 detik: suara 50 pps menyentuh 4 paket dalam
 * 80 ms tapi gerbang waktu menahan sampai 4 detik, jadi latensi
 * terowongan sesaat tidak memicu; QUIC/DNS yang memang mati
 * sudah mengirim ulang beberapa kali dalam 4 detik itu.
 * Semua fungsi di sini dipanggil dengan dgram_mu terkunci,
 * kecuali dgram_fb_decide/note_* yang mengunci sendiri. */
#ifndef DNSTT_DGRAM_FB_MIN_PKTS
#define DNSTT_DGRAM_FB_MIN_PKTS 4
#endif
#ifndef DNSTT_DGRAM_FB_FAIL_MS
#define DNSTT_DGRAM_FB_FAIL_MS 4000
#endif
#ifndef DNSTT_DGRAM_FB_PENALTY_MS
#define DNSTT_DGRAM_FB_PENALTY_MS 60000
#endif
#ifndef DNSTT_DGRAM_FB_PENALTY_MAX_MS
#define DNSTT_DGRAM_FB_PENALTY_MAX_MS 300000
#endif
#define DNSTT_DGRAM_FB_IDLE_RESET_MS 30000
static int dgram_fb_eligible(uint16_t port) { return port != 53; }
/* Indeks entri tujuan, atau -1. create=1: buat entri baru
 * (entri kosong dulu; penuh = timpa yang paling lama diam —
 * hukuman tujuan yang ditimpa terlupakan, batas tabel 128). */
static int dgram_fb_entry(dnstt_session *s, const uint8_t ip[4],
                          uint16_t port, uint32_t now, int create) {
    int empty = -1, oldest = -1;
    uint32_t oldest_age = 0;
    for (int i = 0; i < DNSTT_DGRAM_FB_TABLE; i++) {
        if (!s->dgram_fb[i].used) {
            if (empty < 0) empty = i;
            continue;
        }
        if (s->dgram_fb[i].port == port &&
            memcmp(s->dgram_fb[i].ip, ip, 4) == 0)
            return i;
        uint32_t age = now - s->dgram_fb[i].last_activity_ms;
        if (oldest < 0 || (int32_t)(age - oldest_age) > 0) {
            oldest = i; oldest_age = age;
        }
    }
    if (!create) return -1;
    int idx = empty >= 0 ? empty : oldest;
    if (idx < 0) return -1;
    memset(&s->dgram_fb[idx], 0, sizeof s->dgram_fb[idx]);
    memcpy(s->dgram_fb[idx].ip, ip, 4);
    s->dgram_fb[idx].port = port;
    s->dgram_fb[idx].used = 1;
    s->dgram_fb[idx].last_activity_ms = now;
    s->dgram_fb[idx].penalty_ms = DNSTT_DGRAM_FB_PENALTY_MS;
    return idx;
}
/* 1 = paket ini lewat relay (sedang hukuman, atau baru masuk
 * hukuman karena ambang gagal tercapai), 0 = datagram. */
static int dgram_fb_decide(dnstt_session *s, const uint8_t ip[4],
                           uint16_t port, uint32_t now, int relay_alive) {
    if (!dgram_fb_eligible(port) || !relay_alive) return 0;
    pthread_mutex_lock(&s->dgram_mu);
    int idx = dgram_fb_entry(s, ip, port, now, 0);
    if (idx < 0) { pthread_mutex_unlock(&s->dgram_mu); return 0; }
    int use_relay = 0;
    if (s->dgram_fb[idx].relay_until_ms &&
        (int32_t)(now - s->dgram_fb[idx].relay_until_ms) < 0) {
        use_relay = 1;   /* masih hukuman */
    } else {
        if (s->dgram_fb[idx].relay_until_ms) {
            /* Hukuman habis: masa coba datagram, hitungan bersih.
             * penalty_ms yang sudah naik TETAP disimpan sampai
             * masa coba terbukti dibalas. */
            s->dgram_fb[idx].relay_until_ms = 0;
            s->dgram_fb[idx].unanswered = 0;
            s->dgram_fb[idx].first_unanswered_ms = 0;
        } else if (s->dgram_fb[idx].unanswered > 0 &&
                   (int32_t)(now - s->dgram_fb[idx].last_send_ms) >
                       DNSTT_DGRAM_FB_IDLE_RESET_MS) {
            /* Tujuan lama diam: kegagalan kuno tidak boleh
             * langsung menghukum paket pertama sesudah jeda. */
            s->dgram_fb[idx].unanswered = 0;
            s->dgram_fb[idx].first_unanswered_ms = 0;
            s->dgram_fb[idx].penalty_ms = DNSTT_DGRAM_FB_PENALTY_MS;
        }
        if (s->dgram_fb[idx].unanswered >= DNSTT_DGRAM_FB_MIN_PKTS &&
            s->dgram_fb[idx].first_unanswered_ms &&
            (int32_t)(now - s->dgram_fb[idx].first_unanswered_ms) >=
                DNSTT_DGRAM_FB_FAIL_MS) {
            uint32_t pen = s->dgram_fb[idx].penalty_ms;
            if (!pen) pen = DNSTT_DGRAM_FB_PENALTY_MS;
            s->dgram_fb[idx].relay_until_ms = now + pen;
            uint32_t next = pen * 2;
            if (next > DNSTT_DGRAM_FB_PENALTY_MAX_MS)
                next = DNSTT_DGRAM_FB_PENALTY_MAX_MS;
            s->dgram_fb[idx].penalty_ms = next;
            s->dgram_fb[idx].unanswered = 0;
            s->dgram_fb[idx].first_unanswered_ms = 0;
            s->dgram_fb_events++;
            use_relay = 1;
        }
    }
    if (use_relay) {
        s->dgram_fb[idx].last_activity_ms = now;
        s->dgram_fb_relay_pkts++;
    }
    pthread_mutex_unlock(&s->dgram_mu);
    return use_relay;
}
/* Catat datagram yang benar-benar terkirim burst-nya. Burst
 * gugur headroom BUKAN kegagalan tujuan, jadi tidak dihitung. */
static void dgram_fb_note_sent(dnstt_session *s, const uint8_t ip[4],
                               uint16_t port, uint32_t now) {
    if (!dgram_fb_eligible(port)) return;
    pthread_mutex_lock(&s->dgram_mu);
    int idx = dgram_fb_entry(s, ip, port, now, 1);
    if (idx >= 0) {
        if (s->dgram_fb[idx].unanswered == 0)
            s->dgram_fb[idx].first_unanswered_ms = now ? now : 1;
        if (s->dgram_fb[idx].unanswered < 60000)
            s->dgram_fb[idx].unanswered++;
        s->dgram_fb[idx].last_send_ms = now;
        s->dgram_fb[idx].last_activity_ms = now;
    }
    pthread_mutex_unlock(&s->dgram_mu);
}
/* Balasan datagram utuh dari tujuan. Panggil dengan dgram_mu
 * terkunci (recv_main) — fungsi ini TIDAK mengunci sendiri. */
static void dgram_fb_note_reply(dnstt_session *s, const uint8_t ip[4],
                                uint16_t port, uint32_t now) {
    if (!dgram_fb_eligible(port)) return;
    for (int i = 0; i < DNSTT_DGRAM_FB_TABLE; i++) {
        if (!s->dgram_fb[i].used || s->dgram_fb[i].port != port ||
            memcmp(s->dgram_fb[i].ip, ip, 4) != 0) continue;
        s->dgram_fb[i].unanswered = 0;
        s->dgram_fb[i].first_unanswered_ms = 0;
        s->dgram_fb[i].last_activity_ms = now;
        if (!s->dgram_fb[i].relay_until_ms ||
            (int32_t)(now - s->dgram_fb[i].relay_until_ms) >= 0) {
            /* Masa coba terbukti hidup: hukuman berikutnya
             * kembali ke awal. Selama hukuman, balasan telat
             * tidak membatalkan apa pun. */
            s->dgram_fb[i].relay_until_ms = 0;
            s->dgram_fb[i].penalty_ms = DNSTT_DGRAM_FB_PENALTY_MS;
        }
        return;
    }
}
/* Balasan relay: hanya aktivitas (anti-timpa tabel), TIDAK
 * mereset hitungan/hukuman datagram. dgram_mu terkunci. */
static void dgram_fb_note_relay_reply(dnstt_session *s,
                                      const uint8_t ip[4],
                                      uint16_t port, uint32_t now) {
    if (!dgram_fb_eligible(port)) return;
    for (int i = 0; i < DNSTT_DGRAM_FB_TABLE; i++) {
        if (!s->dgram_fb[i].used || s->dgram_fb[i].port != port ||
            memcmp(s->dgram_fb[i].ip, ip, 4) != 0) continue;
        s->dgram_fb[i].last_activity_ms = now;
        return;
    }
}
/* ===== jalur datagram murni v2: terima downstream =====
 * Satu fragmen terdekripsi -> reassembler; bila datagram lengkap,
 * kirim ke aplikasi lewat io.send ke sender dari peta peer.
 * Poll (frag_total 0) dan fragmen yang gagal dekripsi dibuang diam-diam.
 * Dipanggil hanya dari recv_main (cipher down satu thread).
 * Return 1 bila satu fragmen data berhasil didekripsi + diberi makan
 * ke reassembler (dipakai recv_main untuk jemput instan), 0 bila
 * dibuang. */
static int dgram_handle_fragment(dnstt_session *s, const uint8_t *frag, size_t frag_len) {
    if (!s->dgram_ready || !s->dgram_down || !frag) return 0;
    if (dnstt_dgram_is_poll(frag, frag_len)) return 0; /* poll tidak masuk reassembly */
    uint8_t *pt = s->dgram_pt; /* per sesi, bukan static bersama */
    uint32_t id = 0;
    uint8_t fi = 0, ft = 0, ip[4] = {0, 0, 0, 0};
    uint16_t pp = 0, ap = 0;
    long plen = dnstt_dgram_decrypt(s->dgram_down, frag, frag_len, &id, &fi, &ft,
                                    ip, &pp, &ap, pt, DNSTT_DGRAM_MAX_PLAINTEXT);
    if (plen < 0 || ft == 0) return 0;
    uint32_t now = dnstt_now_ms();
    uint8_t *out = s->dgram_out;
    uint8_t rip[4];
    uint16_t rpp = 0, rap = 0;
    size_t olen = 0;
    struct sockaddr_in sender;
    int have_sender = 0;
    pthread_mutex_lock(&s->dgram_mu);
    dnstt_dgram_peer_map_sweep(&s->dgram_peers, now);
    dnstt_dgram_reasm_sweep(s->dgram_reasm, now);
    int rc = dnstt_dgram_reasm_feed(s->dgram_reasm, id, fi, ft, ip, pp, ap,
                                    pt, (size_t)plen, now,
                                    out + 6, DNSTT_DGRAM_MAX_PLAINTEXT,
                                    rip, &rpp, &rap, &olen);
    if (rc == 1) {
        have_sender = dnstt_dgram_peer_map_get(&s->dgram_peers, rip, rpp, rap, &sender) == 0;
        /* Balasan datagram UTUH dari tujuan ini = jalur datagram
         * terbukti hidup: reset hitungan tak-terjawab fallback.
         * (Fragmen belum lengkap tidak cukup bukti; balasan relay
         * juga tidak — itu hanya membuktikan relay.) */
        dgram_fb_note_reply(s, rip, rpp, now);
    }
    pthread_mutex_unlock(&s->dgram_mu);
    if (rc == 1 && !have_sender)
        __atomic_add_fetch(&s->dgram_down_drop_peer, 1, __ATOMIC_RELAXED);
    if (rc < 0) return 0; /* fragmen ditolak reassembler: tidak memicu jemput */
    /* rc == 0 (diterima, belum lengkap) JUGA memicu jemput instan:
     * sisa fragmennya justru harus diambil sekarang, bukan menunggu
     * timer poll — balasan TURN yang terfragmentasi dan berurutan
     * kalah oleh jendela timeout-nya bila jemput hanya terpicu
     * datagram yang sudah lengkap. */
    if (rc != 1 || !have_sender) return 1;
    /* Bangun datagram aplikasi [IP sumber][port sumber][payload]
     * (format 18081, sama seperti relay) lalu kirim ke pengirim.
     * Payload reassembly ada di out+6; bangun ke buffer terpisah. */
    uint8_t *dg = s->dgram_dg;
    long n = dnstt_udp_app_build(rip, rpp, out + 6, olen, dg, DNSTT_DGRAM_MAX_PLAINTEXT + 6);
    if (n < 0) return 1; /* fragmen tetap terdekripsi + masuk reassembly */
    if (s->dgram_io.send)
        s->dgram_io.send(s->dgram_io.ctx, &sender, dg, (size_t)n);
    return 1;
}
/* Pindai byte stream downstream menjadi fragmen-fragmen datagram.
 * Mode framed (TXT/NULL/dll.): unit {u16 len, isi} per fragmen.
 * Mode mentah (NS): cari magic "DG" + total_len di byte stream.
 * Sisa yang belum jadi satu fragmen utuh ditahan di s->dgram_hold
 * untuk response berikut (fragmen terpotong antar response) —
 * JANGAN dibuang: tanpa hold-back, fragmen itu hilang selamanya
 * (tidak seperti KCP yang mengirim ulang). Return jumlah fragmen
 * data yang berhasil didekripsi + diberi makan ke reassembler
 * (0 bila respons hanya berisi bantalan / tanpa fragmen utuh). */
static int dgram_scan_downstream(dnstt_session *s, const uint8_t *payload, size_t plen) {
    if (!s->dgram_ready || !payload) return 0;
    /* Gabung sisa tahan + payload baru (keduanya <= 8192).
     * Buffer per sesi: recv_main tiap tunnel berjalan sendiri. */
    uint8_t *combined = s->dgram_combined;
    size_t hold = s->dgram_hold_len;
    if (hold > sizeof s->dgram_hold) hold = 0;
    if (hold + plen > 16384) { /* tahan terlalu besar: buang, mulai baru */
        hold = 0;
        s->dgram_hold_len = 0;
    }
    memcpy(combined, s->dgram_hold, hold);
    if (plen > 0) memcpy(combined + hold, payload, plen);
    size_t avail = hold + plen;
    size_t off = 0;
    int fed = 0;
    if (dnstt_mode_framed(s->mode)) {
        while (avail - off >= 2) {
            size_t n = ((size_t)combined[off] << 8) | combined[off + 1];
            if (n == 0) { off += 2; continue; } /* bantalan nol: lewati */
            if (n > 16384) break;      /* panjang rusak: buang sisa */
            if (avail - off - 2 < n) break;      /* unit terpotong: tahan */
            fed += dgram_handle_fragment(s, combined + off + 2, n);
            off += 2 + n;
        }
    } else {
        while (off < avail) {
            /* Cari magic "DG" dari off. */
            size_t m = off;
            while (m + 1 < avail && !(combined[m] == 'D' && combined[m + 1] == 'G')) m++;
            if (m + 1 >= avail) { /* tidak ada magic lengkap: tahan 'D' terakhir bila ada */
                off = (avail > 0 && combined[avail - 1] == 'D') ? avail - 1 : avail;
                break;
            }
            off = m;
            if (avail - off < DNSTT_DGRAM_HDR_LEN) break; /* header terpotong: tahan */
            size_t total = ((size_t)combined[off + 2] << 8) | combined[off + 3];
            if (total < DNSTT_DGRAM_HDR_LEN + DNSTT_DGRAM_TAG_LEN || total > 16384) {
                off += 2; /* magic palsu / panjang rusak: geser, cari lagi */
                continue;
            }
            if (avail - off < total) break; /* fragmen terpotong: tahan */
            fed += dgram_handle_fragment(s, combined + off, total);
            off += total;
        }
    }
    size_t left = avail - off;
    if (left > sizeof s->dgram_hold) left = 0; /* tidak muat: buang (defensif) */
    if (left > 0) memcpy(s->dgram_hold, combined + off, left);
    s->dgram_hold_len = left;
    return fed;
}
static void *recv_main(void *arg) {
    dnstt_session *s = arg;
    /* Buffer 8192 (dulu 4096): response EDNS 4096 + header/question
     * bisa mendekati 4096 byte; payload downstream ~3800 byte. */
    uint8_t wire[8192], payload[8192];
    /* Diagnostik penerima (2026-12-09, read-only): hitung apa yang
     * benar-benar sampai ke HP, tanpa mengubah perilaku apa pun.
     * Semua penghitung lokal di thread ini saja, jadi tanpa race.
     * Bedakan: (a) datagram tak sampai, (b) sampai tapi extract DNS
     * gagal, (c) extract ok tapi KCP menolak semua paket.
     * Respons kosong (plen == 0) itu NORMAL — server mengirim
     * respons kosong untuk tiap poll tanpa data — jadi dihitung
     * terpisah (rx_extract_empty), bukan digabung dengan yang
     * benar-benar rusak (plen < 0, rx_extract_fail). */
    uint32_t rx_total = 0, rx_extract_empty = 0, rx_extract_fail = 0, rx_enet_ok = 0, rx_enet_reject = 0;
    uint32_t rx_dgram_ok = 0, rx_dgram_fail = 0, rx_frame_incomplete = 0;
    uint32_t last_summary_ms = dnstt_now_ms();
    uint32_t last_summary_enet_ok = 0;
    uint32_t last_h_signal_ms = 0, last_k_signal_ms = 0;
    int h_signal_sent = 0, k_signal_sent = 0;
    while (!s->dead) {
        int n = s->tp.recv_wire(s->tp.ctx, wire, sizeof wire, 200);
        uint32_t now = dnstt_now_ms();
        /* Ringkas tiap 60 detik (dulu 10 detik, 2026-12-09: bersihin log
         * biar layar tidak kebanjiran baris yang sama). */
        if ((int32_t)(now - last_summary_ms) >= 60000) {
            /* ".s" hanya bila segmen KCP valid benar-benar bertambah
             * sejak ringkas terakhir — Kotlin membacanya sebagai
             * bukti data segar, jadi ringkas tanpa fragmen baru
             * tidak boleh tercetak (positif-palsu). */
            fprintf(stderr, "[rx] poll-kosong-kirim=%llu poll-kosong-respons=%u isi-ok=%u isi-tolak=%u reassembly-rusak=%u frame-tak-lengkap=%u", (unsigned long long)__atomic_load_n(&s->poll_empty_sent, __ATOMIC_RELAXED), rx_extract_empty, rx_enet_ok, rx_enet_reject, rx_extract_fail, rx_frame_incomplete); fputc(10, stderr); if (rx_enet_ok > last_summary_enet_ok) {
                fprintf(stderr, ".s %u %u %u %u %u %u %u\n",
                        rx_total, rx_extract_empty, rx_extract_fail, rx_enet_ok, rx_enet_reject, rx_dgram_ok, rx_dgram_fail);
                last_summary_enet_ok = rx_enet_ok;
            }
            last_summary_ms = now;
        }
        if (n <= 0) continue;
        if (n < 2) { rx_extract_fail++; continue; } /* tidak ada DNS ID */
        rx_total++;
        if (!h_signal_sent || (int32_t)(now - last_h_signal_ms) >= DNSTT_SIGNAL_MS) {
            fputs(".h\n", stderr);
            h_signal_sent = 1;
            last_h_signal_ms = now;
        }
        /* Routing jawaban: id DNS yang ada di ring datagram (one-shot)
         * = jawaban atas query datagram -> jalur datagram; selain itu
         * = jalur KCP. Id di luar ring TIDAK PERNAH diberi makan ke
         * jalur datagram, dan sebaliknya payload datagram tidak
         * pernah diberi makan ke KCP. */
        uint16_t rx_id = (uint16_t)(((uint16_t)wire[0] << 8) | wire[1]);
        /* Respons qtype lain (NODATA duplikat A dari resolver
         * operator) BUKAN jawaban query kita: abaikan total
         * sebelum akuntansi. Dulu NODATA mencuri cocok DNS ID,
         * respons AAAA asli lalu tak cocok, streak naik, sesi
         * masuk mode FIFO yang mem-pop entri tak terkait. */
        {
            size_t qi = 12;
            while (qi < (size_t)n && wire[qi]) qi += (size_t)wire[qi] + 1;
            if (qi + 4 < (size_t)n) {
                int qt = (wire[qi + 1] << 8) | wire[qi + 2];
                if (qt != dnstt_mode_qtype(s->mode)) continue;
            }
        }
        int is_dgram = 0;
        /* Satu jawaban masuk = satu query terjawab (apa pun isinya):
         * keluarkan entri stempel kirim TERTUA (FIFO — jawaban
         * dihitung per urutan kirim). */
        pthread_mutex_lock(&s->send_mu);
        /* Cocokkan DNS ID (dengan fallback FIFO bila resolver
         * terbukti menulis ulang ID — lihat loss_ring_match).
         * Payload tetap diproses di bawah (data telat yang sah
         * tidak dibuang; replay ditolak lapisan PSK/reassembler). */
        int matched_rtt = loss_ring_match(s, rx_id, now,
                                          n >= 3 && (wire[2] & 0x80) != 0);
        uint32_t pace_rtt = matched_rtt >= 0 ? (uint32_t)(matched_rtt > 0 ? matched_rtt : 1) : 0;
        if (matched_rtt >= 0 && s->in_flight > 0) s->in_flight--;
        s->responses++;
        for (int i = 0; i < DNSTT_DGRAM_RING; i++) {
            if (s->dgram_ring[i].used && s->dgram_ring[i].id == rx_id) {
                if ((int32_t)(now - s->dgram_ring[i].sent_ms) < DNSTT_DGRAM_RING_EXPIRY_MS)
                    is_dgram = 1;
                s->dgram_ring[i].used = 0; /* one-shot: cocok/tidak, entri hangus */
                break;
            }
        }
        pthread_mutex_unlock(&s->send_mu);
        /* pace_rtt = umur entri FIFO tertua, bukan RTT jawaban ini
         * (jawaban resolver bisa acak urutan; entri tertua bisa
         * query yang memang hilang, umurnya mendekati tenggat
         * 2 dtk). Mengumpan angka itu ke pacer membuat bloat
         * palsu dan QPS dipotong ke lantai. Hanya umpan yang
         * masuk akal sebagai RTT. */
        /* REFUSED (RCODE=5) dari resolver = rate-limiter aktif:
         * sinyal policer ke pacer (potong QPS + cooldown), bukan
         * sukses RTT. QR bit wajib supaya query pantulan tidak
         * dihitung. */
        if (n >= 4 && (wire[2] & 0x80) && (wire[3] & 0x0F) == 5)
            dnstt_enet_pace_refused(s->ks);
        else if (pace_rtt > 0)
            /* Sukses lambat tetap sukses: dulu RTT >=1500 ms
             * tidak dilaporkan, query kedaluwarsa 2 dtk dihitung
             * loss, pacer melihat ~100% loss di RTT 2,35 dtk dan
             * terkunci lantai. Sampel dijepit 2500 buat EWMA. */
            dnstt_enet_pace_result(s->ks,
                (int)(pace_rtt > 2500 ? 2500 : pace_rtt));
        int plen = dnstt_extract_downstream(wire, (size_t)n, s->domain, s->mode, payload, sizeof payload);
        if (is_dgram) {
            /* VERIFIKASI: question response datagram mengandung label
             * ".d0" sebelum domain, tapi extract di atas hanya
             * melewati nama question (skip_name) tanpa memvalidasi
             * suffix domain — marker tidak merusak ekstraksi (diuji
             * di tests/test_dgram_client.c, tidak perlu perbaikan). */
            if (plen == 0) continue; /* jawaban poll tanpa data: normal */
            if (plen < 0) { rx_dgram_fail++; if (plen == -2) s->poll_now = 1; continue; }
            rx_dgram_ok++;
            int fed = dgram_scan_downstream(s, payload, (size_t)plen);
            /* Jemput instan (Aturan 2): respons yang MEMBAWA fragmen
             * data -> pompa segera mengirim poll berikutnya tanpa
             * tunggu timer 500 ms (bendera + wake; pompa yang
             * mengirim, dibatasi cap in-flight seperti poll biasa).
             * Respons kosong (plen == 0, di atas) TIDAK memicu apa
             * pun: sesudah balasan kosong, kembali ke cadence timer.
             * Hanya bila peer masih live — tanpa peer, poll percuma. */
            if (fed > 0) {
                int live = 0;
                pthread_mutex_lock(&s->dgram_mu);
                live = dnstt_dgram_peer_map_live_count(&s->dgram_peers, now);
                pthread_mutex_unlock(&s->dgram_mu);
                if (live > 0) {
                    s->dgram_poll_now = 1;
                    if (s->dgram_started && s->dgram_io.wake)
                        s->dgram_io.wake(s->dgram_io.ctx);
                }
            }
            continue;
        }
        if (plen == 0) {
            /* Respons kosong: poll tanpa data. Normal, bukan rusak. */
            rx_extract_empty++;
            continue;
        }
        if (plen < 0) {
            rx_extract_fail++; if (plen == -2) s->poll_now = 1;
            continue;
        }
        int frame_incomplete = 0; if (dnstt_mode_framed(s->mode)) { size_t off = 0; while (off < (size_t)plen) { if ((size_t)plen - off < 2) { frame_incomplete = 1; break; } size_t fl = ((size_t)payload[off] << 8) | payload[off + 1]; if (fl == 0) break; if (fl > (size_t)plen - off - 2) { frame_incomplete = 1; break; } off += 2 + fl; } } if (frame_incomplete) { rx_frame_incomplete++; s->poll_now = 1; } struct feed_ctx fc = { s, 0, 0 };
        uint32_t hh = 2166136261u; for (int i = 0; i < plen; i++) { hh ^= payload[i]; hh *= 16777619u; }
        dnstt_decode_downstream_mode(payload, (size_t)plen, s->mode, feed_cb, &fc); 
        if (fc.hard && demux_other(s, payload, plen)) { fc.any = 1; fprintf(stderr, "[demux] payload plen=%d kode=%d diterima sesi lain", plen, fc.rej); fputc(10, stderr); } if (!fc.any && fc.rej == -3) s->poll_now = 1; if (!fc.any && fc.rej == -4) { s->poll_now = 1; dnstt_enet_flush_queued(s->ks, 1); fc.any = 1; } if (fc.any) rx_enet_ok++; else { rx_enet_reject++; if (rx_enet_reject == 1 || rx_enet_reject % 20 == 0) fprintf(stderr, "[enet-tolak] kode=%d plen=%d total=%llu",
fc.rej, plen, (unsigned long long)rx_enet_reject); fprintf(stderr, " hash=%08x", hh); fputc(10, stderr); }
        if (fc.any) {
            /* Jawaban valid pertama: EDNS yang dipakai terbukti jalan,
             * jangan pernah fallback. (Baca/tulis tanpa kunci: hanya
             * thread ini yang menulis, poll_main hanya membaca.) */
            s->edns_got_valid = 1;
        }
        if (fc.any &&
            (!k_signal_sent || (int32_t)(now - last_k_signal_ms) >= DNSTT_SIGNAL_MS)) {
            fputs(".k\n", stderr);
            k_signal_sent = 1;
            last_k_signal_ms = now;
        }
        if (fc.any) {
            s->poll_now = 1; /* meniru pollChan Go: poll biasa mengganti
                                query yang baru dijawab */
        }
    }
    return NULL;
}
/* Tuning polling (keputusan user 2026-12-06: STABIL di atas hemat).
 * Go ori melebarkan jeda poll saat idle sampai 10 detik; di jalur operator
 * seluler itu bikin jalur keburu dingin (NAT mapping mati) dan gampang
 * putus. Di sini backoff dibatasi POLL_MAX_MS: query poll kosong terjarang
 * tiap ~1,5 detik, yang sekaligus berperan sebagai keepalive NAT.
 * Polling aktif (poll_now / ada data terkirim) tetap rapat seperti Go. */
#define POLL_INIT_MS 500    /* initPollDelay Go */
#define POLL_MAX_MS  1500   /* plafon backoff idle (Go: 10000) */
#define EXTRA_POLL_MIN_MS 40 /* extra poll maks 25/dtk per terowongan */
static void *poll_main(void *arg) {
    dnstt_session *s = arg;
    uint32_t delay = POLL_INIT_MS;
    uint32_t next_poll = dnstt_now_ms() + delay;
    uint32_t last_extra_poll_ms = 0;
    while (!s->dead) {
        struct timespec ts = { 0, 20 * 1000 * 1000 };
        nanosleep(&ts, NULL);
        uint32_t now = dnstt_now_ms();
        /* Fallback EDNS 4096 -> 1400, dua tingkat supaya handshake
         * lambat di jalur lossy tidak dikunci 1400 permanen:
         * - nol respons DNS apa pun dalam PROBE_MS: 4096 (atau
         *   jalurnya) tidak dijawab sama sekali, turun cepat.
         * - respons datang tapi belum ada yang valid: beri waktu
         *   PROBE_RESP_MS — loss acak biasanya meloloskan satu
         *   jawaban valid dalam jendela ini; penolakan ukuran yang
         *   deterministik tetap turun ke 1400 sesudahnya, masih di
         *   dalam batas handshake mode manual.
         * Sekali fallback dalam sesi ini, tidak naik lagi. */
        {
            uint32_t probe_ms = DNSTT_EDNS_PROBE_MS;
            if (!s->edns_got_valid) {
                pthread_mutex_lock(&s->send_mu);
                if (s->responses > 0) probe_ms = DNSTT_EDNS_PROBE_RESP_MS;
                pthread_mutex_unlock(&s->send_mu);
            }
            if (dnstt_edns_should_fallback(s->edns_size, s->edns_got_valid,
                                           s->edns_probe_start_ms, now, probe_ms)) {
                s->edns_size = DNSTT_EDNS_FALLBACK;
                session_update_response_budget(s);
                fputs(".\n", stderr);
            }
        }
        /* Sweep kedaluwarsa per-kueri (perbaikan #2, 2026-12-11):
         * kueri yang lebih tua dari DNSTT_IN_FLIGHT_STALE_MS tanpa
         * jawaban = hilang: keluarkan dari ring, hitung di
         * loss_win_lost, bebaskan in_flight. MENGGANTIKAN reset kasar
         * lama (in_flight = 0 bila 2 detik tanpa jawaban) — tujuan
         * sama (membebaskan in_flight supaya pipeline jalan lagi),
         * tapi per-kueri, bukan borongan, dan loss-nya terhitung
         * sehingga pemotong adaptif bisa bereaksi. */
        int expired = 0;
        uint32_t stale_ms = in_flight_stale_ms(s);
        pthread_mutex_lock(&s->send_mu);
        while (s->loss_ring_len > 0 &&
               (int32_t)(now - s->loss_ring[0].sent_ms) > (int32_t)stale_ms) {
            loss_ring_remove(s, 0);
            s->loss_win_lost++;
            expired++;
            if (s->in_flight > 0) s->in_flight--;
        }
        /* Evaluasi jendela loss HANYA saat kirim (regresi #74 §7 #2:
         * evaluasi timer tiap ~2 detik dari poll_main DICABUT —
         * tidak pernah terbukti membantu di lapangan, sementara
         * overshoot-nya nyata (cap terjepit ke lantai 16 pulih
         * ~12–22 menit). Perilaku #72 yang terbukti jalan. */
        pthread_mutex_unlock(&s->send_mu);
        /* Query kedaluwarsa DIUMPAN ke pacer sebagai loss, satu
         * laporan per query hilang (jitter fix 2026-12-15).
         * Keberatan lama (penyebut token vs pembilang semua query)
         * sudah hilang: penyebut pacer sekarang hasil terlapor
         * (respons sukses + query hilang, keduanya mencakup semua
         * jenis query), jadi rasionya jujur. Tanpa umpan ini AIMD
         * buta terhadap loss resolver: simulasi pola produksi
         * lama menunjukkan QPS naik 80 -> plafon 240 walau 50%
         * query hilang, membanjiri resolver dan menghantam
         * datagram UDP (jitter 700 ms / loss 50% di PixelTest).
         * loss_win_lost tetap mengatur cap in-flight seperti dulu. */
        for (int i = 0; i < expired; i++)
            dnstt_enet_pace_result(s->ks, -1);
        if (s->poll_now && now - last_extra_poll_ms >= EXTRA_POLL_MIN_MS) {
            s->poll_now = 0;
            last_extra_poll_ms = now;
            /* Extra poll dipicu jawaban data: self-clocking (laju =
             * laju jawaban), bebas pacer supaya pipeline downstream
             * tidak kering — tapi dijepit maks 25/dtk per
             * terowongan (dulu tick poll_main 20 ms = 50/dtk, dua
             * terowongan 100 QPS tak terpacer di luar pacer).
             * Bendera poll_now TIDAK dibersihkan bila terlalu
             * rapat: extra poll berikutnya hanya tertunda sampai
             * 40 ms, bukan hilang. Poll timer tetap digerbang. */
            /* Extra poll kini memakai token pacer BERSAMA dulu
             * (akuntansi agregat semua tunnel). Bila token habis,
             * lantai agregat 25/detik untuk semua tunnel menjaga
             * pickup downstream tetap hidup tanpa banjir tak
             * terpacer per tunnel. Bila ada paket antre, poll ini
             * membawa paket itu — jangan buang query kosong. */
            /* Pipeline awal (in-flight < 8): extra poll adalah
             * pengganti query yang baru dijawab (self-clocking),
             * bukan laju baru; menggerbangnya dengan token membuat
             * pipeline tidak pernah terbentuk sebelum AIMD naik
             * (regresi e2e: in-flight maks 3). Di atas 8, token
             * bersama yang mengatur. */
            /* Disiplin query (regresi 2026-12-15): extra poll
             * TIDAK lagi bypass token (dulu shallow <8 bebas
             * 25/dtk/tunnel + lantai agregat bebas; digabung ramp
             * AIMD + window besar, laju query agregat jauh di atas
             * batas resolver operator -> penalty box -> handshake
             * tunnel berikutnya mati 60 dtk). Batch data antre
             * tetap prioritas: flush token=1 (pra-konek bypass di
             * lapisan ENet supaya CONNECT/ACK tidak kelaparan),
             * poll kosong hanya bila token pacer tersedia
             * (reserve 2 untuk data). */
            /* Pipeline self-clocking hanya bila AIMD sudah
             * membuktikan headroom (qps > 30: resolver cepat &
             * bersih). Di lantai qps (jalur operator sempit /
             * penalty), extra poll wajib token supaya laju query
             * agregat tidak melewati batas resolver. */
            pthread_mutex_lock(&s->send_mu);
            int shallow = s->in_flight < 8;
            pthread_mutex_unlock(&s->send_mu);
            double pace_ewma = dnstt_enet_pace_rtt_ewma(s->ks);
            int self_clock = shallow &&
                (dnstt_enet_pace_qps(s->ks) > 30 ||
                 (pace_ewma > 0 && pace_ewma < 50));
            int fr = dnstt_enet_flush_queued(s->ks,
                                             self_clock ? 0 : 1);
            if (fr < 0) s->poll_now = 1; /* token/in-flight penuh:
             * pickup jangan hilang, coba lagi 40 ms berikut */
            /* Cek headroom in-flight SEBELUM memakan token reserve
             * (timer poll sudah begitu; extra-poll belum): token
             * untuk poll yang ditolak gerbang in-flight = budget
             * data hangus. */
            int extra_headroom;
            pthread_mutex_lock(&s->send_mu);
            extra_headroom = s->in_flight <
                dnstt_enet_in_flight_limit(s->in_flight_cap);
            pthread_mutex_unlock(&s->send_mu);
            if (fr == 0 && extra_headroom && (self_clock ||
                            dnstt_enet_pace_poll(s->ks))) {
                session_send_packet(s, NULL, 0);
            } else if (fr == 0) {
                /* Lantai pickup downstream agregat 5/dtk: tanpa
                 * ini poll kosong selalu kalah reserve token dari
                 * retransmit data dan echo stream macet total
                 * (test_dgram_server). 5/dtk cukup menjemput,
                 * jauh di bawah banjir extra-poll lama 25/dtk/tunnel.
                 * (20/dtk diuji 2026-12-16: test_carrier_e2e
                 * handshake tunnel 2 mati kena penalty box —
                 * jangan naikkan tanpa bukti e2e hijau.) */
                static _Atomic uint32_t last_pickup_ms;
                uint32_t prev = atomic_load(&last_pickup_ms);
                if (now - prev >= 200 &&
                    atomic_compare_exchange_strong(&last_pickup_ms,
                                                   &prev, now))
                    session_send_packet(s, NULL, 0);
            }
            delay = POLL_INIT_MS; next_poll = now + delay;
        } else if (!s->poll_now && (int32_t)(now - next_poll) >= 0 && now - s->last_enet_send_ms >= delay) {
            /* Poll sebelum terhubung bebas pacer: jawaban
             * handshake/VERIFY_CONNECT hanya bisa turun lewat
             * poll, menggerbangnya memperpanjang connect melewati
             * deadline server. Sesudah terhubung, batch antrean
             * memakai satu token; poll kosong hanya bila antrean
             * kosong dan token tersedia. */
            if (!dnstt_enet_is_connected(s->ks)) {
                if (dnstt_enet_flush_queued(s->ks, 0) == 0)
                    session_send_packet(s, NULL, 0);
            } else { dnstt_enet_flush_queued(s->ks, 1);
                /* Cek headroom in-flight SEBELUM memakan token:
                 * token yang terpotong untuk poll yang lalu
                 * ditolak gerbang in-flight adalah budget terbuang
                 * tepat sebelum data tiba. */
                pthread_mutex_lock(&s->send_mu);
                int headroom = s->in_flight <
                    dnstt_enet_in_flight_limit(s->in_flight_cap);
                pthread_mutex_unlock(&s->send_mu);
                if (1)
                    session_send_packet(s, NULL, 0);
            }
            delay = delay * 2 > POLL_MAX_MS ? POLL_MAX_MS : delay * 2;
            next_poll = dnstt_now_ms() + delay;
        } else if ((int32_t)(now - next_poll) >= 0) {
            next_poll = now + delay; /* baru saja ada kiriman data; tunda poll */
        }
    }
    return NULL;
}
/* ===== jalur datagram murni v2: pompa (uplink) =====
 * Satu thread per sesi. Membaca datagram aplikasi dari io.recv
 * (poll 200 ms) dan merutekannya (lihat dgram_handle_app):
 * tahap 2 semua-UDP — semua port tujuan unicast publik lewat
 * datagram (dipecah jadi fragmen <= anggaran plaintext upstream,
 * dienkripsi, dikirim SERENTAK sebagai burst), kecuali fallback
 * global 443 / fallback per-tujuan yang sedang hukuman relay.
 * Tujuan terblokir dibuang. Tanpa setup/round-trip di level
 * datagram: datagram PERTAMA sesudah sesi up langsung mengalir
 * (peer map + reassembler dibuat malas). Datagram yang
 * payload-nya > 16384, butuh > 255 fragmen, atau anggarannya 0
 * DIBUANG UTUH (bukan dipotong). Poll: tiap ~150 ms bila ada
 * peer yang masih live (< 30 dtk) — poll HANYA dikirim saat ada
 * peer live, supaya tidak membanjiri resolver saat idle;
 * ditambah jemput instan (Aturan 2) sesudah respons berisi data.
 * Dulu poll 500 ms dan hanya peer STUN/TURN (3478/5349) yang
 * dirapatkan ke 150 ms: media WebRTC langsung (srflx, port acak)
 * dan UDP realtime lain kena kuantisasi jemput 500 ms — satu
 * poll hilang/tertunda cap langsung jadi lonjakan jitter
 * ratusan ms. Sekarang semua peer live 150 ms: biayanya cuma
 * ~6,7 QPS selama peer live, kecil dibanding pacer ENet.
 * Prioritas burst tetap khusus 3478/5349 (dgram_cls_port). */
#define DNSTT_DGRAM_POLL_MS 150
/* Jeda heartbeat pompa (tes boleh menimpa lewat
 * -DDNSTT_DGRAM_HEARTBEAT_MS=... supaya heartbeat cepat tercetak;
 * produksi tetap 60 detik). */
#ifndef DNSTT_DGRAM_HEARTBEAT_MS
#define DNSTT_DGRAM_HEARTBEAT_MS 60000
#endif
/* Hitung datagram yang dibuang pompa (diagnosa #65-LOG2). Dipanggil
 * thread pompa saja; kunci diambil di sini karena getter dibaca
 * thread lain (dan heartbeat). */
static void dgram_drop_inc(dnstt_session *s, uint64_t *counter) {
    pthread_mutex_lock(&s->dgram_mu);
    (*counter)++;
    pthread_mutex_unlock(&s->dgram_mu);
}
static int dgram_cls_port(uint16_t port) {
    return port == 53 || port == 3478 || port == 5349;
}
static void dgram_cls_inc(dnstt_session *s, uint64_t *counter) {
    pthread_mutex_lock(&s->dgram_mu);
    (*counter)++;
    pthread_mutex_unlock(&s->dgram_mu);
}
/* Laporkan counter kelas khusus ke server (saluran diagnosa aman):
 * satu datagram khusus terenkripsi ke 0.0.0.0:0, server mencatatnya
 * di log VPS. Tidak ada angka/port yang tampil di HP. Hanya kirim
 * bila berubah sejak laporan terakhir; gagal headroom = coba lagi
 * periode berikutnya (nilai *_sent tidak dimajukan). Dipanggil
 * thread pompa berkala. */
#ifndef DNSTT_DGRAM_COUNTER_MS
#define DNSTT_DGRAM_COUNTER_MS 10000
#endif
static void dgram_cls_report(dnstt_session *s) {
    if (!s->dgram_ready || !s->dgram_up) return;
    uint64_t v[3];
    pthread_mutex_lock(&s->dgram_mu);
    v[0] = s->dgram_cls_rx; v[1] = s->dgram_cls_burst;
    v[2] = s->dgram_cls_notready;
    int changed = v[0] != s->dgram_cls_sent_rx ||
                  v[1] != s->dgram_cls_sent_burst ||
                  v[2] != s->dgram_cls_sent_notready;
    pthread_mutex_unlock(&s->dgram_mu);
    if (!changed) return;
    uint8_t plain[DNSTT_DGRAM_COUNTER_LEN];
    plain[0] = DNSTT_DGRAM_COUNTER_MAGIC0;
    plain[1] = DNSTT_DGRAM_COUNTER_MAGIC1;
    plain[2] = DNSTT_DGRAM_COUNTER_MAGIC2;
    plain[3] = DNSTT_DGRAM_COUNTER_MAGIC3;
    for (int i = 0; i < 3; i++)
        for (int j = 0; j < 8; j++)
            plain[4 + i * 8 + j] = (uint8_t)(v[i] >> (56 - 8 * j));
    pthread_mutex_lock(&s->dgram_mu);
    uint32_t id = s->dgram_id_next++;
    if (id == 0) id = s->dgram_id_next++;
    pthread_mutex_unlock(&s->dgram_mu);
    uint8_t zero_ip[4] = {0, 0, 0, 0};
    uint8_t frag[DNSTT_DGRAM_HDR_LEN + DNSTT_DGRAM_COUNTER_LEN +
                 DNSTT_DGRAM_TAG_LEN];
    long fl = dnstt_dgram_encrypt(s->dgram_up, id, 0, 1, zero_ip, 0, 0,
                                  plain, sizeof plain, frag, sizeof frag);
    if (fl < 0) return;
    /* Kirim tanpa tunggu headroom: laporan tidak boleh menahan
     * pompa (datagram aplikasi berikutnya) sampai 200 ms. */
    if (session_send_dgram(s, frag, (size_t)fl) != 0) return;
    pthread_mutex_lock(&s->dgram_mu);
    s->dgram_cls_sent_rx = v[0];
    s->dgram_cls_sent_burst = v[1];
    s->dgram_cls_sent_notready = v[2];
    pthread_mutex_unlock(&s->dgram_mu);
}
/* Magic frame kontrol fallback 443 (Kotlin -> engine, loopback
 * 127.0.0.1:18081, frame [0.0.0.0][port 0][magic persis]): 0.0.0.0:0
 * bukan tujuan valid, jadi tidak ada tabrakan dengan trafik nyata. */
#define DNSTT_FB443_ON "q7f3a91c04bd82e6"    /* 16 byte */
#define DNSTT_FB443_OFF "q7f3a91c04bd82e60"  /* 17 byte */
/* Kirim satu datagram aplikasi lewat relay aliran + catat peer
 * balasan relay (app_port=0). Balasan datagram telat tetap sampai
 * lewat entri app_port asli yang tidak dihapus. Tulis non-blokir:
 * relay macet tidak menahan pompa, datagram ini dibuang. */
static void dgram_send_relay(dnstt_session *s, const uint8_t ip[4],
                             uint16_t port, const uint8_t *payload,
                             size_t plen, const struct sockaddr_in *sender) {
    pthread_mutex_lock(&s->dgram_mu);
    dnstt_dgram_peer_map_put(&s->dgram_peers, ip, port, 0, sender,
                             dnstt_now_ms());
    pthread_mutex_unlock(&s->dgram_mu);
    dnstt_udp_relay_send_frame_try(s->relay_st, ip, port, payload, plen);
}
static void dgram_handle_app(dnstt_session *s, const uint8_t *dgram, size_t len,
                             const struct sockaddr_in *sender, uint32_t now) {
    uint8_t ip[4];
    uint16_t port = 0;
    const uint8_t *payload = NULL;
    size_t plen = 0;
    if (dnstt_udp_app_parse(dgram, len, ip, &port, &payload, &plen) != 0) {
        dgram_drop_inc(s, &s->dgram_drop_parse);
        return;
    }
    /* Frame kontrol fallback 443: SEBELUM routing (dan sebelum cek
     * siap/oversize, supaya kontrol tetap jalan walau jalur belum
     * siap) — tapi sesudah parse, jadi 0.0.0.0:0 yang lolos parse
     * normal diperiksa di sini. Payload HARUS persis salah satu
     * magic; frame biasa ke 0.0.0.0:0 tanpa magic persis TIDAK
     * mengubah flag dan dibuang sebagai tujuan terblokir.
     * Bukan buangan: tidak masuk counter dgram_drop_* mana pun. */
    if (ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] == 0 && port == 0) {
        if (plen == sizeof DNSTT_FB443_ON - 1 &&
            memcmp(payload, DNSTT_FB443_ON, plen) == 0) {
            s->dgram_relay_443 = 1;
            return;
        }
        if (plen == sizeof DNSTT_FB443_OFF - 1 &&
            memcmp(payload, DNSTT_FB443_OFF, plen) == 0) {
            s->dgram_relay_443 = 0;
            return;
        }
    }
    int cls = dgram_cls_port(port);
    if (cls) dgram_cls_inc(s, &s->dgram_cls_rx);
    /* Tujuan bukan unicast publik / port 0: buang di sini, jangan
     * masuk terowongan sama sekali (hemat query, tidak memicu
     * fallback relay, tidak mengotori peta peer). Ini termasuk
     * broadcast/multicast (mDNS/SSDP LAN tidak ada artinya lewat
     * VPS) dan tujuan private HP. Server memblokir lagi di kedua
     * jalur egress sebagai lapis keamanan utama. */
    if (dnstt_udp_dst_blocked(ip, port)) {
        pthread_mutex_lock(&s->dgram_mu);
        s->dgram_blocked_pkts++;
        pthread_mutex_unlock(&s->dgram_mu);
        return;
    }
    if (!s->dgram_ready || !s->dgram_up) {
        dgram_drop_inc(s, &s->dgram_drop_notready);
        if (cls) dgram_cls_inc(s, &s->dgram_cls_notready);
        return;
    }
    if (plen > DNSTT_DGRAM_MAX_PLAINTEXT) {
        dgram_drop_inc(s, &s->dgram_drop_oversize);
        return; /* oversize: buang utuh */
    }
    /* Tahap 2 semua-UDP: SEMUA port tujuan unicast publik lewat
     * datagram murni (53/443/3478/5349 seperti sebelumnya, kini
     * juga game/VoIP/WireGuard/NTP/port acak lain) — tanpa
     * head-of-line blocking relay KCP. Dua pengecualian relay:
     * (1) fallback global 443 (flag Kotlin, diagnosa #70 §7 #3)
     *     selama relay hidup; relay mati -> 443 datagram lagi.
     * (2) fallback otomatis per-tujuan IP:port (dgram_fb_*):
     *     tujuan yang terbukti tidak membalas lewat datagram
     *     dialihkan ke relay selama masa hukuman. Port 53 tidak
     *     ikut (2): fallback DNS-over-TCP Kotlin + probe Cek.
     * Relay tidak tersedia = tetap datagram untuk keduanya,
     * tidak pernah dibuang hanya karena relay mati. Stream relay
     * yang mati tidak bisa dibuka ulang di sesi yang sama
     * (server hanya mengintip magic di stream pertama), jadi
     * pemulihan relay penuh tetap lewat reconnect. */
    int relay_alive = s->relay_st && !s->relay_dead;
    int use_relay = 0;
    if (0 && port == 443 && relay_alive) { /* datagram utama; QUIC relay hanya fallback fb_decide */
        use_relay = 1;
        pthread_mutex_lock(&s->dgram_mu);
        s->dgram_relay_443_count++;
        pthread_mutex_unlock(&s->dgram_mu);
    } else if (dgram_fb_decide(s, ip, port, now, relay_alive)) {
        use_relay = 1;
    }
    if (use_relay) {
        dgram_send_relay(s, ip, port, payload, plen, sender);
        return;
    }
    /* Anggaran plaintext per fragmen: MTU sesi - 35, dijepit batas
     * satu query DNS (223 - 35 = 188). Mode A (MTU 80) -> 45 byte/
     * fragmen: datagram 1350 byte = 30 fragmen; mode TXT (MTU ~130)
     * -> ~95-99 byte/fragmen: 1350 byte = ~14 fragmen. */
    size_t budget = dnstt_dgram_max_plaintext_up(s->mtu);
    if (budget > (size_t)(DNSTT_MAX_PACKET - DNSTT_DGRAM_HDR_LEN - DNSTT_DGRAM_TAG_LEN))
        budget = (size_t)(DNSTT_MAX_PACKET - DNSTT_DGRAM_HDR_LEN - DNSTT_DGRAM_TAG_LEN);
    /* Qname wire maks 255 oktet termasuk marker ".d0" (+ ".l0"
     * varian lama). Unit qname = 1 + fragmen terenkripsi
     * (plaintext + header/tag 35), jadi plaintext juga dibatasi
     * anggaran unit qname - 36. Tanpa ini fragmen penuh domain
     * panjang menghasilkan qname 257+ oktet yang ditolak. */
    {
        size_t extra = 3 + (dnstt_mode_is_legacy_text(s->mode) ? 3 : 0);
        size_t units = dnstt_qname_max_unit_bytes(s->domain, extra);
        size_t qbudget = units > 36 ? units - 36 : 0;
        if (budget > qbudget) budget = qbudget;
    }
    size_t nf = budget == 0 ? (size_t)DNSTT_DGRAM_MAX_FRAGS + 1
                            : (plen == 0 ? 1 : (plen + budget - 1) / budget);
    /* Paket jumbo (2026-12-12): fragmen yang dibutuhkan melebihi
     * batas burst cap saat ini (cap ciut lantai 16 -> biasa maks
     * 12, QUIC 1350 B @MTU 80 = 30 fragmen tidak akan pernah
     * terkirim) atau > 255 fragmen / anggaran 0. Dulu gugur
     * all-or-nothing selamanya tanpa fallback. Sekarang paket
     * ITU langsung lewat relay aliran (relay sanggup s.d. 16384 B,
     * sama dengan batas plaintext datagram; di atas itu tetap
     * gugur di cek oversize sebelumnya). Aturan per-paket tanpa
     * hukuman tujuan: paket kecil tujuan sama tetap datagram, dan
     * begitu cap pulih paket besar kembali datagram sendiri.
     * QUIC 443 dipilih relay, bukan drop paksa turun TCP: jalur
     * relay 443 memang sudah ada (fallback global), drop hanya
     * melawan hysteresis browser/Kotlin. Port 53 dikecualikan
     * seperti fallback per-tujuan (DNS-over-TCP Kotlin + probe
     * Cek). Relay mati = gugur utuh seperti dulu. Burst gugur
     * karena in-flight sesaat penuh (nf masih <= batas) BUKAN
     * jumbo: tetap dibuang, headroom TURN tidak dihitung gagal. */
    if (nf > DNSTT_DGRAM_MAX_FRAGS ||
        nf > (size_t)dnstt_dgram_burst_limit(s->in_flight_cap, cls)) {
        if (relay_alive && port != 53) {
            pthread_mutex_lock(&s->dgram_mu);
            s->dgram_fb_relay_pkts++;
            pthread_mutex_unlock(&s->dgram_mu);
            dgram_send_relay(s, ip, port, payload, plen, sender);
        } else {
            dgram_drop_inc(s, &s->dgram_drop_oversize);
        }
        return;
    }
    uint16_t app_port = ntohs(sender->sin_port);
    pthread_mutex_lock(&s->dgram_mu);
    dnstt_dgram_peer_map_put(&s->dgram_peers, ip, port, app_port, sender, now);
    uint32_t id = s->dgram_id_next++;
    if (id == 0) id = s->dgram_id_next++;
    pthread_mutex_unlock(&s->dgram_mu);
    size_t frag_cap = DNSTT_DGRAM_HDR_LEN + budget + DNSTT_DGRAM_TAG_LEN;
    size_t *lens = malloc(nf * sizeof *lens);
    uint8_t *buf = malloc(nf * frag_cap);
    if (!lens || !buf) {
        dgram_drop_inc(s, &s->dgram_drop_encrypt);
        free(lens); free(buf); return;
    }
    /* Enkripsi semua fragmen dulu (di luar send_mu); semua fragmen
     * kecuali terakhir sebaiknya sama besar (potongan rata). */
    size_t off = 0;
    for (size_t i = 0; i < nf; i++) {
        size_t chunk = plen - off > budget ? budget : plen - off;
        long fl = dnstt_dgram_encrypt(s->dgram_up, id, (uint8_t)i, (uint8_t)nf,
                                      ip, port, app_port,
                                      payload + off, chunk, buf + i * frag_cap, frag_cap);
        if (fl < 0) {
            dgram_drop_inc(s, &s->dgram_drop_encrypt);
            free(lens); free(buf); return;
        }
        lens[i] = (size_t)fl;
        off += chunk;
    }
    /* Burst serentak; bila headroom tidak cukup, datagram dibuang
     * utuh oleh burst (tanpa satu pun fragmen terkirim). */
    if (session_send_dgram_burst(s, buf, lens, (int)nf, cls) != 0) {
        dgram_drop_inc(s, &s->dgram_drop_burst);
        if (cls) dgram_cls_inc(s, &s->dgram_cls_burst);
    } else {
        dgram_fb_note_sent(s, ip, port, now);
    }
    free(lens);
    free(buf);
}
static void *dgram_pump_main(void *arg) {
    dnstt_session *s = arg;
    /* Buffer 65536 (datagram UDP maks): supaya datagram oversize
     * (> 16384 payload) tiba UTUH lalu dibuang oleh cek di
     * dgram_handle_app — bukan terpotong diam-diam oleh recv. */
    uint8_t buf[65536];
    uint32_t last_poll_ms = 0, last_sweep_ms = 0, last_hb_ms = dnstt_now_ms();
    uint32_t last_cls_ms = dnstt_now_ms();
    int exit_errno = 0;
    while (!s->dead) {
        size_t len = 0;
        struct sockaddr_in sender;
        memset(&sender, 0, sizeof sender);
        int r = -1;
        if (!s->dgram_io.recv) break; /* io tidak ada: pompa tidak bisa jalan */
        /* Timeout recv mengikuti kerapihan poll: peer live ->
         * bangun tiap 100 ms supaya poll 150 ms benar-benar tercapai
         * (recv 200 ms akan menjepitnya ke ~200 ms); selain itu
         * 200 ms seperti semula. */
        pthread_mutex_lock(&s->dgram_mu);
        int peer_live = dnstt_dgram_peer_map_live_count(&s->dgram_peers,
                                                        dnstt_now_ms()) > 0;
        pthread_mutex_unlock(&s->dgram_mu);
        r = s->dgram_io.recv(s->dgram_io.ctx, buf, sizeof buf, &len, &sender,
                             peer_live ? 100 : 200);
        if (r < 0) {
            /* recv gagal: errno dibaca SEGERA (sebelum syscall lain).
             * EINTR (sinyal) = sementara, coba lagi — satu sinyal liar
             * tidak boleh membunuh jalur UDP (diagnosa #63: pompa mati
             * ~1 detik sesudah Cek, diduga EINTR/POLLERR tanpa retry). */
            exit_errno = errno;
            if (exit_errno == EINTR) {
                pthread_mutex_lock(&s->dgram_mu);
                s->dgram_pump_eintr++;
                pthread_mutex_unlock(&s->dgram_mu);
                continue;
            }
            break; /* fatal: keluar loop, dicatat di bawah */
        }
        uint32_t now = dnstt_now_ms();
        if (r > 0) {
            pthread_mutex_lock(&s->dgram_mu);
            s->dgram_pump_rx++;
            pthread_mutex_unlock(&s->dgram_mu);
            dgram_handle_app(s, buf, len, &sender, now);
        }
        /* Jemput instan (Aturan 2): bendera dari recv_main (respons
         * berisi data) -> poll segera, tanpa tunggu timer 500 ms.
         * Beberapa respons yang datang sebelum pompa bangun bergabung
         * jadi satu poll (tidak banjir). Bila cap in-flight penuh,
         * poll dibuang dan timer yang mengambil alih (last_poll_ms
         * tidak dimajukan bila kirim gagal). */
        /* Instant poll dibatasi jeda 40 ms (cermin EXTRA_POLL_MIN_MS
         * ENet; dulu tanpa jeda: tiap respons datagram memicu query
         * baru, ~49,6% query lapangan adalah poll) + token pacer
         * reserve (dnstt_enet_pace_poll menyisakan 2 token data
         * TCP). Timer poll 150 ms tetap bebas sebagai lantai
         * drain/keepalive. Bendera tidak dibersihkan bila terlalu
         * rapat/token habis: jemput berikutnya tertunda, bukan
         * hilang. */
        if (s->dgram_poll_now &&
            (int32_t)(now - last_poll_ms) >= 40 &&
            dnstt_enet_pace_poll(s->ks)) {
            s->dgram_poll_now = 0;
            int live = 0;
            pthread_mutex_lock(&s->dgram_mu);
            live = dnstt_dgram_peer_map_live_count(&s->dgram_peers, now);
            pthread_mutex_unlock(&s->dgram_mu);
            if (live > 0) {
                uint8_t poll[64];
                long pn = dnstt_dgram_build_poll(s->dgram_up, poll, sizeof poll);
                if (pn > 0 && session_send_dgram(s, poll, (size_t)pn) == 0) {
                    last_poll_ms = now;
                    pthread_mutex_lock(&s->dgram_mu);
                    s->dgram_pump_polls++;
                    pthread_mutex_unlock(&s->dgram_mu);
                } else {
                    /* Cap in-flight penuh: jangan hilangkan jemput
                     * instan ini — pasang lagi benderanya supaya
                     * putaran pompa berikut (<=100 ms, sesudah
                     * sebagian respons membebaskan slot) mencoba
                     * lagi, bukan menunggu timer poll. */
                    s->dgram_poll_now = 1;
                }
            }
        }
        if ((int32_t)(now - last_sweep_ms) >= 1000) {
            last_sweep_ms = now;
            pthread_mutex_lock(&s->dgram_mu);
            dnstt_dgram_peer_map_sweep(&s->dgram_peers, now);
            dnstt_dgram_reasm_sweep(s->dgram_reasm, now);
            pthread_mutex_unlock(&s->dgram_mu);
        }
        /* Poll HANYA bila ada peer live: server membalas poll dengan
         * fragmen downstream yang antre (atau kosong). Interval
         * DNSTT_DGRAM_POLL_MS (150 ms) untuk semua peer live. */
        if ((int32_t)(now - last_poll_ms) >= DNSTT_DGRAM_POLL_MS) {
            last_poll_ms = now;
            int live = 0;
            pthread_mutex_lock(&s->dgram_mu);
            live = dnstt_dgram_peer_map_live_count(&s->dgram_peers, now);
            pthread_mutex_unlock(&s->dgram_mu);
            if (live > 0) {
                uint8_t poll[64];
                long pn = dnstt_dgram_build_poll(s->dgram_up, poll, sizeof poll);
                if (pn > 0 && session_send_dgram(s, poll, (size_t)pn) == 0) {
                    pthread_mutex_lock(&s->dgram_mu);
                    s->dgram_pump_polls++;
                    pthread_mutex_unlock(&s->dgram_mu);
                }
            }
        }
        /* Laporan counter kelas khusus ke server tiap
         * DNSTT_DGRAM_COUNTER_MS (10 dtk) bila berubah. */
        if ((int32_t)(now - last_cls_ms) >= DNSTT_DGRAM_COUNTER_MS) {
            last_cls_ms = now;
            dgram_cls_report(s);
        }
        /* Heartbeat tiap DNSTT_DGRAM_HEARTBEAT_MS (60 detik produksi):
         * pompa masih hidup + angka — supaya diagnosis berikut tidak
         * buta bila pompa berhenti lagi. `buang` = total datagram
         * yang dibuang pompa (lihat dnstt_session_dgram_drop_stats
         * untuk rincian per sebab). `turun-buang` = balasan downstream
         * yang dibuang di HP (diagnosa #66): reassembly kedaluwarsa /
         * slot penuh / pengirim tak dikenal / lain — supaya 219 -> 10
         * tidak lagi buta. */
        if ((int32_t)(now - last_hb_ms) >= DNSTT_DGRAM_HEARTBEAT_MS) {
            last_hb_ms = now;
            int live = 0;
            uint64_t polls, rx, eintr, drops;
            uint64_t down_expired = 0, down_noslot = 0, down_peer = 0, down_other = 0;
            pthread_mutex_lock(&s->dgram_mu);
            live = dnstt_dgram_peer_map_live_count(&s->dgram_peers, now);
            polls = s->dgram_pump_polls;
            rx = s->dgram_pump_rx;
            eintr = s->dgram_pump_eintr;
            drops = s->dgram_drop_parse + s->dgram_drop_oversize +
                    s->dgram_drop_burst + s->dgram_drop_encrypt +
                    s->dgram_drop_notready;
            if (s->dgram_reasm) {
                uint64_t down_inconsistent = 0, down_reasm_other = 0;
                dnstt_dgram_reasm_drop_stats(s->dgram_reasm, &down_expired, &down_noslot,
                                             &down_inconsistent, &down_reasm_other);
                down_other = down_inconsistent + down_reasm_other;
            }
            down_peer = __atomic_load_n(&s->dgram_down_drop_peer, __ATOMIC_RELAXED);
            pthread_mutex_unlock(&s->dgram_mu);
            uint64_t down_drops = down_expired + down_noslot + down_peer + down_other;
            uint64_t relay443;
            pthread_mutex_lock(&s->dgram_mu);
            relay443 = s->dgram_relay_443_count;
            pthread_mutex_unlock(&s->dgram_mu);
            /* Cap + hitungan loss ikut dicetak (fluktuasi #68 +
             * diagnosa #72 §7 #2): sawtooth pemotong adaptif
             * sebelumnya tidak bisa dibuktikan dari log HP karena
             * cap tidak pernah tercetak; di #72 cap betah 128 walau
             * balasan hilang 97% — heartbeat kini mencetak juga
             * loss_win_lost / sent_win jendela berjalan + jumlah
             * evaluasi (window_eval), supaya meter terlihat di
             * lapangan, bukan hanya di lab. Dibaca di bawah send_mu
             * (blok kunci sendiri, tidak bersarang dengan dgram_mu
             * di atas) — cap + hitungan dijaga send_mu, heartbeat
             * jalan di thread pompa.
             * BATAS: ini cap SESI POMPA SAJA (terowongan pertama
             * yang hidup). Cap sesi kedua TIDAK tercetak: pompa
             * hanya memegang pointer sesinya sendiri; daftar sesi
             * (sess[]) lokal di main() dan dnstt_tunnels hanya
             * menyimpan enet, bukan dnstt_session — menjangkaunya
             * butuh registry global baru (hack), jadi tidak
             * dilakukan. Sesi kedua pun tidak punya pompa/
             * heartbeat sendiri. */
            int cap_now;
            uint32_t loss_lost_now, sent_win_now, eval_now;
            pthread_mutex_lock(&s->send_mu);
            cap_now = s->in_flight_cap;
            loss_lost_now = s->loss_win_lost;
            sent_win_now = s->sent_win;
            eval_now = s->window_eval_count;
            pthread_mutex_unlock(&s->send_mu);
            fprintf(stderr, ".h %d %llu %llu %llu %llu %llu %llu %llu %llu %llu %d %llu %u %u %u\n",
                    live, (unsigned long long)polls,
                    (unsigned long long)rx, (unsigned long long)eintr,
                    (unsigned long long)drops, (unsigned long long)down_drops,
                    (unsigned long long)down_expired, (unsigned long long)down_noslot,
                    (unsigned long long)down_peer, (unsigned long long)down_other,
                    cap_now, (unsigned long long)relay443,
                    loss_lost_now, sent_win_now, eval_now);
        }
    }
    /* Pompa keluar: JANGAN diam-diam (diagnosa #63). Bedakan sesi mati
     * normal (teardown/reconnect, errno 0) dari recv yang gagal. */
    pthread_mutex_lock(&s->dgram_mu);
    s->dgram_pump_exited = 1;
    s->dgram_pump_exit_errno = exit_errno;
    uint64_t polls = s->dgram_pump_polls, rx = s->dgram_pump_rx, eintr = s->dgram_pump_eintr;
    uint64_t drops = s->dgram_drop_parse + s->dgram_drop_oversize +
                     s->dgram_drop_burst + s->dgram_drop_encrypt +
                     s->dgram_drop_notready;
    uint64_t down_expired = 0, down_noslot = 0, down_other = 0;
    if (s->dgram_reasm) {
        uint64_t down_inconsistent = 0, down_reasm_other = 0;
        dnstt_dgram_reasm_drop_stats(s->dgram_reasm, &down_expired, &down_noslot,
                                     &down_inconsistent, &down_reasm_other);
        down_other = down_inconsistent + down_reasm_other;
    }
    uint64_t down_peer = __atomic_load_n(&s->dgram_down_drop_peer, __ATOMIC_RELAXED);
    uint64_t down_drops = down_expired + down_noslot + down_peer + down_other;
    pthread_mutex_unlock(&s->dgram_mu);
    fprintf(stderr, ".x %d %d %llu %llu %llu %llu %llu\n",
            s->dead ? 1 : 0, exit_errno,
            (unsigned long long)polls,
            (unsigned long long)rx, (unsigned long long)eintr,
            (unsigned long long)drops, (unsigned long long)down_drops);
    return NULL;
}
int dnstt_session_dgram_ready(dnstt_session *s) {
    return s ? s->dgram_ready : 0;
}
/* Statistik pompa datagram (diagnosa #63): 0 ok. Parameter NULL
 * boleh (diabaikan). */
int dnstt_session_dgram_pump_stats(dnstt_session *s, uint64_t *polls_out, uint64_t *rx_out,
                                   uint64_t *eintr_out, int *exited_out, int *exit_errno_out) {
    if (!s) return -1;
    pthread_mutex_lock(&s->dgram_mu);
    if (polls_out) *polls_out = s->dgram_pump_polls;
    if (rx_out) *rx_out = s->dgram_pump_rx;
    if (eintr_out) *eintr_out = s->dgram_pump_eintr;
    if (exited_out) *exited_out = s->dgram_pump_exited;
    if (exit_errno_out) *exit_errno_out = s->dgram_pump_exit_errno;
    pthread_mutex_unlock(&s->dgram_mu);
    return 0;
}
/* Rincian datagram yang dibuang pompa (diagnosa #65-LOG2): 0 ok.
 * Parameter NULL boleh (diabaikan). */
int dnstt_session_dgram_drop_stats(dnstt_session *s, uint64_t *parse_out, uint64_t *oversize_out,
                                   uint64_t *burst_out, uint64_t *encrypt_out, uint64_t *notready_out) {
    if (!s) return -1;
    pthread_mutex_lock(&s->dgram_mu);
    if (parse_out) *parse_out = s->dgram_drop_parse;
    if (oversize_out) *oversize_out = s->dgram_drop_oversize;
    if (burst_out) *burst_out = s->dgram_drop_burst;
    if (encrypt_out) *encrypt_out = s->dgram_drop_encrypt;
    if (notready_out) *notready_out = s->dgram_drop_notready;
    pthread_mutex_unlock(&s->dgram_mu);
    return 0;
}
int dnstt_session_dgram_cls_stats(dnstt_session *s, uint64_t *rx_out,
                                  uint64_t *burst_out, uint64_t *notready_out) {
    if (!s) return -1;
    pthread_mutex_lock(&s->dgram_mu);
    if (rx_out) *rx_out = s->dgram_cls_rx;
    if (burst_out) *burst_out = s->dgram_cls_burst;
    if (notready_out) *notready_out = s->dgram_cls_notready;
    pthread_mutex_unlock(&s->dgram_mu);
    return 0;
}
/* Rincian datagram downstream yang dibuang di HP (diagnosa #66):
 * reassembly kedaluwarsa / slot penuh / pengirim tak dikenal /
 * lain (tidak-konsisten + semua -1 reassembly lain). 0 ok, -1 bila
 * sesi NULL. Parameter keluaran boleh NULL. Dipakai tes + heartbeat. */
int dnstt_session_dgram_fb_stats(dnstt_session *s, uint64_t *events_out,
                                 uint64_t *relay_pkts_out,
                                 uint64_t *blocked_out) {
    if (!s) return -1;
    pthread_mutex_lock(&s->dgram_mu);
    if (events_out) *events_out = s->dgram_fb_events;
    if (relay_pkts_out) *relay_pkts_out = s->dgram_fb_relay_pkts;
    if (blocked_out) *blocked_out = s->dgram_blocked_pkts;
    pthread_mutex_unlock(&s->dgram_mu);
    return 0;
}
int dnstt_session_dgram_down_drop_stats(dnstt_session *s, uint64_t *expired_out, uint64_t *noslot_out,
                                        uint64_t *peer_out, uint64_t *other_out) {
    if (!s) return -1;
    pthread_mutex_lock(&s->dgram_mu);
    uint64_t inconsistent = 0, reasm_other = 0;
    if (s->dgram_reasm)
        dnstt_dgram_reasm_drop_stats(s->dgram_reasm, expired_out, noslot_out,
                                     &inconsistent, &reasm_other);
    else {
        if (expired_out) *expired_out = 0;
        if (noslot_out) *noslot_out = 0;
    }
    if (other_out) *other_out = inconsistent + reasm_other;
    if (peer_out) *peer_out = __atomic_load_n(&s->dgram_down_drop_peer, __ATOMIC_RELAXED);
    pthread_mutex_unlock(&s->dgram_mu);
    return 0;
}
int dnstt_session_dgram_key(dnstt_session *s, uint8_t out32[32]) {
    if (!s || !out32 || !s->dgram_ready) return -1;
    memcpy(out32, s->dgram_key, 32);
    return 0;
}
int dnstt_session_start_dgram_pump(dnstt_session *s, const dnstt_dgram_app_io *io) {
    if (!s || !io || !io->recv || !io->send) return -1;
    if (!s->dgram_ready) return -1;
    if (s->dgram_started) return -1;
    s->dgram_io = *io;
    if (pthread_create(&s->dgram_thread, NULL, dgram_pump_main, s) != 0) return -1;
    s->dgram_started = 1;
    return 0;
}
/* ===== thread balasan relay (fallback) =====
 * Baca frame relay dari stream (sudah di dalam stream PSK yang
 * terenkripsi — tidak pakai kripto datagram), cari pengirim di peta
 * peer dengan kunci (src_ip, src_port, app_port=0), kirim ke
 * aplikasi via io.send. Frame untuk kunci yang tidak ada (balasan
 * tak diminta / pengirim sudah lupa) dibuang. Berhenti bersih bila
 * stream tutup (FIN/error) — semua UDP tetap datagram. */
static void *relay_reply_main(void *arg) {
    dnstt_session *s = arg;
    uint8_t hdr[DNSTT_UDP_RELAY_FRAME_HDR];
    uint8_t *payload = malloc(DNSTT_UDP_RELAY_MAX_PAYLOAD);
    if (!payload) { s->relay_dead = 1; return NULL; }
    for (;;) {
        long h = dnstt_enet_read(s->relay_st, hdr, sizeof hdr);
        if (h != (long)sizeof hdr) break; /* FIN/error: stream tutup */
        uint8_t ip[4]; uint16_t port, plen;
        if (dnstt_udp_frame_decode_hdr(hdr, ip, &port, &plen) != 0) break;
        long r = dnstt_enet_read(s->relay_st, payload, plen);
        if (r != plen) break;
        struct sockaddr_in sender;
        int have_sender = 0;
        pthread_mutex_lock(&s->dgram_mu);
        have_sender = dnstt_dgram_peer_map_get(&s->dgram_peers, ip, port, 0, &sender) == 0;
        /* Balasan relay BUKAN bukti datagram hidup: hanya
         * aktivitas tabel fallback, hukuman tidak berubah. */
        dgram_fb_note_relay_reply(s, ip, port, dnstt_now_ms());
        pthread_mutex_unlock(&s->dgram_mu);
        if (!have_sender) { /* balasan tak diminta: buang (dihitung, diagnosa #66) */
            __atomic_add_fetch(&s->dgram_down_drop_peer, 1, __ATOMIC_RELAXED);
            continue;
        }
        static __thread uint8_t dg[6 + DNSTT_UDP_RELAY_MAX_PAYLOAD];
        long n = dnstt_udp_app_build(ip, port, payload, plen, dg, DNSTT_DGRAM_MAX_PLAINTEXT + 6);
        if (n < 0) continue;
        if (s->dgram_io.send)
            s->dgram_io.send(s->dgram_io.ctx, &sender, dg, (size_t)n);
    }
    free(payload);
    s->relay_dead = 1;
    return NULL;
}
int dnstt_session_attach_relay_stream(dnstt_session *s, dnstt_enet_stream *st) {
    if (!s || !st) return -1;
    if (!s->dgram_started) return -1; /* butuh io.send untuk balasan */
    if (s->relay_started) return -1;
    s->relay_st = st;
    s->relay_dead = 0;
    if (pthread_create(&s->relay_thread, NULL, relay_reply_main, s) != 0) {
        s->relay_st = NULL;
        return -1;
    }
    s->relay_started = 1;
    return 0;
}
int dnstt_session_relay_alive(dnstt_session *s) {
    if (!s || !s->relay_started) return 0;
    return !s->relay_dead;
}
static void session_update_response_budget(dnstt_session *s) {
    if (!s || !s->ks) return;
    int edns = s->edns_size;
    if ((s->mode == DNSTT_MODE_A || s->mode == DNSTT_MODE_AAAA ||
         s->mode == DNSTT_MODE_NAPTR || s->mode == DNSTT_MODE_MX ||
         s->mode == DNSTT_MODE_SRV || s->mode == DNSTT_MODE_PTR ||
         s->mode == DNSTT_MODE_CNAME) && edns > 1024)
        edns = 1024; /* samakan cap server, BDP tidak overestimate 3,5x */
    int cap = dnstt_server_mode_capacity(s->mode, edns); if ((s->mode == DNSTT_MODE_A || s->mode == DNSTT_MODE_AAAA || s->mode == DNSTT_MODE_NAPTR || s->mode == DNSTT_MODE_MX || s->mode == DNSTT_MODE_SRV || s->mode == DNSTT_MODE_PTR || s->mode == DNSTT_MODE_CNAME) && cap > 120) cap = 120;
    if (cap > 0) dnstt_enet_set_response_budget(s->ks, cap);
}
void dnstt_session_set_mode(dnstt_session *s, dnstt_mode mode) {
    if (!s) return;
    s->mode = mode;
    session_update_batch_budget(s);
    session_update_response_budget(s);
}

int dnstt_edns_should_fallback(int edns_size, int got_valid,
                               uint32_t start_ms, uint32_t now_ms, uint32_t probe_ms) {
    if (edns_size <= DNSTT_EDNS_FALLBACK) return 0; /* sudah 1400 / di bawahnya */
    if (got_valid) return 0;                        /* 4096 terbukti jalan */
    return (int32_t)(now_ms - start_ms) >= (int32_t)probe_ms;
}
void dnstt_session_set_edns(dnstt_session *s, int edns_size) {
    if (!s) return;
    pthread_mutex_lock(&s->send_mu);
    s->edns_size = dnstt_edns_clamp(edns_size);
    s->edns_probe_start_ms = dnstt_now_ms();   /* mulai hitung probe dari sini */
    pthread_mutex_unlock(&s->send_mu);
    session_update_response_budget(s);
}
int dnstt_session_edns(dnstt_session *s) {
    if (!s) return DNSTT_EDNS_FALLBACK;
    pthread_mutex_lock(&s->send_mu);
    int e = s->edns_size;
    pthread_mutex_unlock(&s->send_mu);
    return e;
}

int dnstt_session_max_in_flight(dnstt_session *s) {
    if (!s) return 0;
    pthread_mutex_lock(&s->send_mu);
    int m = s->max_in_flight;
    pthread_mutex_unlock(&s->send_mu);
    return m;
}

dnstt_session *dnstt_session_new(const dnstt_dns_transport *tp, const char *domain, int mtu) {
    dnstt_session *s = calloc(1, sizeof *s);
    if (!s) return NULL;
    s->tp = *tp;
    snprintf(s->domain, sizeof s->domain, "%s", domain);
    sys_rng(s->cid.id, 8);
    if (mtu < 0) mtu = dnstt_enet_mtu_for_domain(domain);
    if (mtu < 80) { free(s); return NULL; }
    s->mtu = mtu;
    pthread_mutex_init(&s->send_mu, NULL);
    pthread_mutex_init(&s->dgram_mu, NULL);
    dnstt_dgram_peer_map_init(&s->dgram_peers);
    s->dgram_reasm = dnstt_dgram_reasm_new();
    if (!s->dgram_reasm) { pthread_mutex_destroy(&s->dgram_mu); pthread_mutex_destroy(&s->send_mu); free(s); return NULL; }
    sys_rng((uint8_t *)&s->dgram_id_next, 4);
    if (s->dgram_id_next == 0) s->dgram_id_next = 1;
    sys_rng((uint8_t *)&s->dns_id, 2);
    s->ks = dnstt_enet_new(rand_u32(), mtu, 0, enet_output, s);
    if (!s->ks) { free(s); return NULL; }
    session_update_batch_budget(s);
    s->in_flight_cap = DNSTT_IN_FLIGHT_INIT;
    s->last_send_ms = dnstt_now_ms();
    s->last_enet_send_ms = s->last_send_ms; /* EDNS default 4096; fallback ke 1400 menurut probe dua
     * tingkat di poll_main. */
    s->edns_size = DNSTT_EDNS_DEFAULT;
    s->edns_got_valid = 0;
    s->edns_probe_start_ms = dnstt_now_ms();
    session_update_response_budget(s);
    { static _Atomic int sesi_total; fprintf(stderr, "[sesi] dibuat total=%d", atomic_fetch_add(&sesi_total, 1) + 1); fputc(10, stderr); } reg_add(s); if (pthread_create(&s->recv_thread, NULL, recv_main, s) != 0) { dnstt_session_free(s); return NULL; }
    s->recv_started = 1;
    if (pthread_create(&s->poll_thread, NULL, poll_main, s) != 0) { dnstt_session_free(s); return NULL; }
    s->poll_started = 1;
    return s;
}
dnstt_enet_session *dnstt_session_connect_timeout(dnstt_session *s, const uint8_t psk[32], uint32_t timeout_ms) {
    uint32_t deadline = timeout_ms ? dnstt_now_ms() + timeout_ms : 0;
    uint8_t key[32];
    if (dnstt_enet_handshake(s->ks, psk, deadline, key) != 0) return NULL;
    s->dgram_up = dnstt_dgram_cipher_new(key, 0);
    s->dgram_down = dnstt_dgram_cipher_new(key, 1);
    s->dgram_ready = (s->dgram_up && s->dgram_down);
    if (s->dgram_ready) memcpy(s->dgram_key, key, 32);
    else {
        dnstt_dgram_cipher_free(s->dgram_up);
        dnstt_dgram_cipher_free(s->dgram_down);
        s->dgram_up = s->dgram_down = NULL;
    }
    memset(key, 0, sizeof key);
    return s->ks;
}
int dnstt_session_got_response(dnstt_session *s) {
    if (!s) return 0;
    pthread_mutex_lock(&s->send_mu);
    int got = s->responses > 0;
    pthread_mutex_unlock(&s->send_mu);
    return got;
}
dnstt_session *dnstt_session_connect_auto(const dnstt_dns_transport *tp, const char *domain,
    const uint8_t psk[32], const dnstt_mode *order, int norder,
    uint32_t trial_ms, dnstt_mode *mode_out, dnstt_enet_session **enet_out,
    int *stopped_early) {
    if (stopped_early) *stopped_early = 0;
    for (int i = 0; i < norder; i++) {
        dnstt_mode m = order[i];
        dnstt_session *s = dnstt_session_new(tp, domain, dnstt_mode_is_addr(m) ? 132 : -1);
        if (!s) continue;
        dnstt_session_set_mode(s, m);
        dnstt_enet_session *enet = dnstt_session_connect_timeout(s, psk, trial_ms);
        if (enet) {
            if (mode_out) *mode_out = m;
            if (enet_out) *enet_out = enet;
            return s;
        }
        int got = dnstt_session_got_response(s);
        dnstt_session_free(s);
        if (got) {
            if (stopped_early) *stopped_early = 1;
            return NULL;
        }
    }
    return NULL;
}
dnstt_enet_session *dnstt_session_connect(dnstt_session *s, const uint8_t psk[32]) {
    return dnstt_session_connect_timeout(s, psk, 0);
}
void dnstt_session_free(dnstt_session *s) { reg_del(s);
    if (!s) return;
    s->dead = 1;
    /* Tutup stream relay dulu: membangunkan thread balasan yang
     * sedang menunggu di dnstt_enet_read, supaya join di bawah
     * tidak menggantung. Pompa yang sedang menulis frame relay ke
     * stream yang ditutup cukup gagal (datagram itu dibuang). */
    if (s->relay_started && s->relay_st) dnstt_enet_close_stream(s->relay_st);
    /* Bangunkan pompa datagram yang sedang menunggu di io.recv. */
    if (s->dgram_started && s->dgram_io.close) s->dgram_io.close(s->dgram_io.ctx);
    /* Join thread dulu: tanpa ini thread recv/poll bisa menyentuh s dan
     * s->ks setelah dibebaskan (use-after-free di jalur gagal-buat sesi).
     * recv terbangun <=200 ms (timeout recv_wire), poll <=20 ms, pompa
     * datagram <=200 ms (timeout io.recv), balasan relay segera
     * (FIN stream). */
    if (s->recv_started) pthread_join(s->recv_thread, NULL);
    if (s->poll_started) pthread_join(s->poll_thread, NULL);
    if (s->dgram_started) pthread_join(s->dgram_thread, NULL);
    if (s->relay_started) pthread_join(s->relay_thread, NULL);
    if (s->ks) dnstt_enet_session_free(s->ks);
    dnstt_dgram_cipher_free(s->dgram_up);
    dnstt_dgram_cipher_free(s->dgram_down);
    if (s->dgram_reasm) dnstt_dgram_reasm_free(s->dgram_reasm);
    memset(s->dgram_key, 0, sizeof s->dgram_key);
    pthread_mutex_destroy(&s->dgram_mu);
    pthread_mutex_destroy(&s->send_mu);
    free(s);
}
