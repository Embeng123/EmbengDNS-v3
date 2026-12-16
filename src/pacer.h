/* Adaptive token-bucket pacer untuk jalur DNS EmbengDNS (prototipe).
 *
 * Tujuan: mengunci laju query DNS (QPS) secara rata (pacing), lalu
 * menyesuaikan QPS naik/turun bertahap mengikuti loss + RTT, supaya
 * tidak memicu rate-limit resolver operator (by.U/Telkomsel/XL).
 *
 * Bukan Brutal CC: laju tidak pernah dipaksa; saat loss naik atau
 * RTT membengkak, QPS dipotong (multiplicative decrease), saat jalur
 * bersih QPS naik pelan (additive increase) — pola AIMD ala BBR-lite.
 */
#ifndef EMBENG_PACER_H
#define EMBENG_PACER_H

#include <stdint.h>
#include <pthread.h>

typedef struct {
    double qps;          /* laju target query/detik saat ini */
    double qps_min;      /* lantai (jangan sampai tunnel mati) */
    double qps_max;      /* plafon (jangan picu rate-limit operator) */
    double tokens;       /* token bucket saat ini */
    double burst;        /* kapasitas bucket (query) */
    uint64_t last_ms;    /* isi ulang terakhir */
    double rtt_ewma_ms;  /* RTT rata-rata bergerak */
    double rtt_min_ms;   /* RTT terbaik teramati */
    uint32_t sent;       /* token terpakai sejak penyesuaian terakhir */
    uint32_t results;    /* hasil terlapor (sukses+hilang) sejak penyesuaian;
                          * INI penyebut loss — bukan sent: hasil yang
                          * dilaporkan mencakup query tanpa token (poll
                          * ekstra/datagram) dan token mencakup paket yang
                          * hasilnya belum tentu dilaporkan, jadi lost/sent
                          * tidak sinkron (jitter fix 2026-12-15: loss 50%
                          * di lapangan tapi QPS tetap naik ke plafon). */
    uint32_t lost;       /* query hilang sejak penyesuaian terakhir */
    uint64_t last_adj_ms;
    uint32_t consec_lost; /* timeout beruntun (deteksi policer CGNAT) */
    uint64_t cooldown_until_ms; /* jeda kirim sesudah policer terdeteksi */
    double learned_max;  /* plafon hasil belajar dari rate-limit:
                          * sesudah loss berat, kenaikan ditahan di
                          * bawah titik yang memicu limit selama
                          * learned_until_ms, supaya tidak burst ->
                          * limit -> runtuh berulang (konsistensi) */
    uint64_t learned_until_ms;
} embeng_pacer;

/* qps_awal: mulai konservatif, mis. 20. qps_max per operator nanti:
 * by.U ~60, XL lebih longgar. burst kecil (4) = pacing rata. */
void pacer_init(embeng_pacer *p, double qps_awal, double qps_min,
                double qps_max, double burst, uint64_t now_ms);

/* Boleh kirim 1 query sekarang? 1 = boleh (token dipotong). */
int pacer_try_send(embeng_pacer *p, uint64_t now_ms);

/* Seperti pacer_try_send, tapi hanya bila sesudah pemotongan masih
 * tersisa `reserve` token. Untuk poll kosong: poll tidak boleh
 * mencuri token terakhir dari paket data yang antre sesaat
 * sesudahnya (prioritas data > poll, regresi 2026-12-15). */
int pacer_try_send_reserve(embeng_pacer *p, uint64_t now_ms, double reserve);

/* Kembalikan 1 token: query yang tokennya sudah dipotong ternyata
 * TIDAK terkirim (ditolak gerbang in-flight/transport gagal).
 * Tanpa refund, retry flush tiap ~3 ms selama in-flight jenuh
 * membakar token secepat refill-nya: bucket tidak pernah terisi
 * dan pipeline pulih jauh di bawah QPS nominal (lapangan
 * 2026-12-16 CONNECT ok, ClientHello timeout). */
void pacer_refund(embeng_pacer *p);

/* ms sampai token berikutnya tersedia (0 bila boleh sekarang). */
uint32_t pacer_wait_ms(embeng_pacer *p, uint64_t now_ms);

/* Lapor hasil: rtt_ms >= 0 bila dibalas, -1 bila timeout/hilang. */
void pacer_on_result(embeng_pacer *p, int rtt_ms, uint64_t now_ms);

/* Resolver membalas REFUSED (RCODE=5): tanda rate-limiter aktif.
 * Potong QPS x0,6 + cooldown 250 ms seketika, tanpa menunggu
 * jendela AIMD 500 ms. */
void pacer_on_refused(embeng_pacer *p, uint64_t now_ms);

/* Pacer bersama satu proses client: semua tunnel menuju resolver
 * yang sama berbagi SATU AIMD dan satu plafon agregat. Sebelumnya
 * tiap tunnel punya AIMD sendiri, jadi N tunnel bisa bersama-sama
 * melewati rate-limit resolver sebelum salah satu sempat mundur.
 * Plafon agregat boleh diskalakan jumlah tunnel x pengali window
 * oleh pemanggil; yang disatukan adalah pengendaliannya. */
typedef struct {
    embeng_pacer pacer;
    pthread_mutex_t mu;
    int initialized;
    int users;
} embeng_pacer_shared;

void pacer_shared_init(embeng_pacer_shared *sp, double qps_awal,
                       double qps_min, double qps_max, double burst,
                       uint64_t now_ms);
void pacer_shared_set_max(embeng_pacer_shared *sp, double qps_max);
int pacer_shared_try_send(embeng_pacer_shared *sp, uint64_t now_ms);
int pacer_shared_try_send_reserve(embeng_pacer_shared *sp, uint64_t now_ms,
                                  double reserve);
void pacer_shared_refund(embeng_pacer_shared *sp);
void pacer_shared_on_result(embeng_pacer_shared *sp, int rtt_ms,
                            uint64_t now_ms);
void pacer_shared_on_refused(embeng_pacer_shared *sp, uint64_t now_ms);
double pacer_shared_qps(embeng_pacer_shared *sp);
double pacer_shared_rtt_ewma(embeng_pacer_shared *sp);
int pacer_shared_users(embeng_pacer_shared *sp);
void pacer_shared_release(embeng_pacer_shared *sp);

#endif
