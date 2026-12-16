#include "pacer.h"

static double clampd(double v, double lo, double hi) {
    return v < lo ? lo : (v > hi ? hi : v);
}

void pacer_init(embeng_pacer *p, double qps_awal, double qps_min,
                double qps_max, double burst, uint64_t now_ms) {
    p->qps_min = qps_min;
    p->qps_max = qps_max;
    p->qps = clampd(qps_awal, qps_min, qps_max);
    p->burst = burst;
    p->tokens = 1.0; /* slow-start: bukan burst penuh di t=0 (micro-burst CGNAT) */
    p->last_ms = now_ms;
    p->rtt_ewma_ms = 0;
    p->rtt_min_ms = 0;
    p->sent = 0;
    p->results = 0;
    p->lost = 0;
    p->last_adj_ms = now_ms;
    p->consec_lost = 0;
    p->cooldown_until_ms = 0;
    p->learned_max = 0;
    p->learned_until_ms = 0;
}

static void refill(embeng_pacer *p, uint64_t now_ms) {
    if (now_ms < p->cooldown_until_ms) { p->last_ms = now_ms; return; }
    if (now_ms <= p->last_ms) return;
    double dt = (double)(now_ms - p->last_ms) / 1000.0;
    p->tokens = clampd(p->tokens + p->qps * dt, 0, p->burst);
    p->last_ms = now_ms;
}

int pacer_try_send(embeng_pacer *p, uint64_t now_ms) {
    refill(p, now_ms);
    if (p->tokens < 1.0) return 0;
    p->tokens -= 1.0;
    p->sent++;
    return 1;
}

int pacer_try_send_reserve(embeng_pacer *p, uint64_t now_ms, double reserve) {
    refill(p, now_ms);
    if (p->tokens < 1.0 + reserve) return 0;
    p->tokens -= 1.0;
    p->sent++;
    return 1;
}

void pacer_refund(embeng_pacer *p) {
    p->tokens = clampd(p->tokens + 1.0, 0, p->burst);
    if (p->sent > 0) p->sent--;
}

uint32_t pacer_wait_ms(embeng_pacer *p, uint64_t now_ms) {
    refill(p, now_ms);
    if (p->tokens >= 1.0) return 0;
    double need = (1.0 - p->tokens) / p->qps; /* detik */
    return (uint32_t)(need * 1000.0) + 1;
}

/* Policer CGNAT/resolver terdeteksi: mundur tegas x0,6, kosongkan
 * token, cooldown 250 ms (refill berhenti), plafon belajar 70%
 * laju pemicu selama 30 dtk. Sekali per cooldown supaya batch
 * kedaluwarsa tidak memotong berulang. */
static void pacer_policer_cut(embeng_pacer *p, uint64_t now_ms, int force) {
    if (now_ms < p->cooldown_until_ms) { p->consec_lost = 0; return; }
    /* Di lantai, potong timeout hanya membunuh duty cycle
     * (cooldown berulang, kirim aktual ~10 QPS di RTT 2,35 dtk).
     * REFUSED tetap dipotong (force). */
    if (!force && p->qps <= p->qps_min * 1.2) { p->consec_lost = 0; return; }
    if (p->qps > 30) {
        p->learned_max = p->qps * 0.70;
        p->learned_until_ms = now_ms + 30000;
    }
    p->qps = clampd(p->qps * 0.60, p->qps_min, p->qps_max);
    p->tokens = 0;
    p->cooldown_until_ms = now_ms + 250;
    p->last_ms = now_ms;
    p->last_adj_ms = now_ms;
    p->consec_lost = 0;
}
void pacer_on_refused(embeng_pacer *p, uint64_t now_ms) {
    p->results++;
    p->lost++;
    pacer_policer_cut(p, now_ms, 1);
}
void pacer_on_result(embeng_pacer *p, int rtt_ms, uint64_t now_ms) {
    p->results++;
    if (rtt_ms >= 0) {
        if (p->rtt_min_ms == 0 || rtt_ms < p->rtt_min_ms)
            p->rtt_min_ms = rtt_ms;
        p->rtt_ewma_ms = p->rtt_ewma_ms == 0
            ? rtt_ms
            : p->rtt_ewma_ms * 0.875 + rtt_ms * 0.125;
    } else {
        p->lost++;
    }
    /* Deteksi policer: 1 timeout tunggal = loss radio biasa (AIMD
     * jendela yang menangani, tanpa potong drastis); 3 timeout
     * beruntun tanpa satu pun balasan = rate-limiter CGNAT/
     * resolver, potong seketika + cooldown. */
    if (rtt_ms >= 0) p->consec_lost = 0;
    else if (++p->consec_lost >= 3) pacer_policer_cut(p, now_ms, 0);

    /* Sesuaikan paling cepat tiap 500 ms dan sesudah >= 8 hasil.
     * Penyebut loss = hasil terlapor (sukses+hilang), BUKAN token
     * terkirim: pemanggil melaporkan hasil SEMUA query (termasuk
     * poll ekstra/datagram yang tidak memakai token), sedangkan
     * token hanya untuk paket ENet/poll timer. Dulu lost/sent
     * membuat loss 50% terbaca ~2% (lost hanya 1 per 500 ms dari
     * statistik ENet) sehingga QPS naik terus ke plafon dan
     * membanjiri resolver — jitter/loss datagram ikut meledak. */
    if (now_ms - p->last_adj_ms < 500) return;
    if (now_ms - p->last_adj_ms > 2500) {
        /* Sampel terlalu jarang (idle: cuma laporan RTT berkala
         * thread servis): jendela basi dibuang tanpa penyesuaian,
         * supaya QPS tidak merangkak naik ke plafon selama idle
         * lalu meledak saat trafik mulai lagi. Trafik aktif
         * menyesuaikan tiap ~500 ms, jadi ambang ini tidak
         * menyentuhnya. */
        p->sent = 0; p->results = 0; p->lost = 0;
        p->last_adj_ms = now_ms;
        return;
    }
    uint32_t total = p->results;
    /* Sampel jarang (client manual/idle: 1 laporan/500ms) tidak
     * pernah mencapai 8 dalam jendela 2,5dtk, AIMD membeku di
     * qps awal selamanya. Sesudah 2dtk, 2 sampel cukup. */
    if (total < 8 && !(total >= 2 && now_ms - p->last_adj_ms >= 2000 &&
                       p->rtt_ewma_ms > 0 && p->rtt_ewma_ms < 50))
        return;
    double loss = total ? (double)p->lost / (double)total : 0;
    double bloat = (p->rtt_min_ms > 0)
        ? p->rtt_ewma_ms / p->rtt_min_ms : 1.0;

    /* Bloat TIDAK boleh memotong di jalur seluler normal:
     * ukur lapangan by.U 2026-12-16 RTT min 65 ms tapi rata-rata
     * 819 ms (jitter radio), rasio bloat ~12 permanen — ambang
     * lama (bloat>2 & ewma>700) memotong QPS x0,85 tiap 500 ms
     * sampai terkunci lantai 20 selamanya, semua qtype lemot
     * dan browser tidak kebuka. Sinyal kongesti yang jujur di
     * jalur ini adalah LOSS (dan policer cut), bukan rasio RTT.
     * Bloat hanya ikut memotong bila RTT mutlak sudah ekstrem
     * (>2,5 dtk, antrean benar-benar meledak). */
    if (loss > 0.10 || (bloat > 4.0 && p->rtt_ewma_ms > 2500)) {
        /* Jalur ditahan operator: mundur tegas 40%. Sesi TIDAK
         * diputus; laju diturunkan sampai resolver mau menjawab
         * lagi, lalu naik kembali dari titik aman itu. */
        /* Ingat titik pemicu limit: 85% laju sebelum mundur
         * jadi plafon sementara 30 detik. */
        if (p->qps > 30) {
            p->learned_max = p->qps * 0.70;
            p->learned_until_ms = now_ms + 30000;
        }
        p->qps = clampd(p->qps * 0.60, p->qps_min, p->qps_max);
    } else if (loss > 0.03) {
        p->qps = clampd(p->qps * 0.85, p->qps_min, p->qps_max);
    } else if (loss < 0.01) {
        /* Sangat bersih: naik 25% + 2 QPS per penyesuaian.
         * Ramp lama (+5%+1) butuh puluhan detik dari 40 QPS ke
         * ribuan QPS yang dibutuhkan mode TXT/HTTPS di operator
         * longgar (20 Mbps ~2.270 respons/s pada 1.101 B).
         * Kenaikan tetap per 500 ms dan hanya sesudah >=8 hasil
         * bersih, jadi loss berikutnya langsung memicu mundur
         * di atas; plafon preset tetap mengikat. */
        /* Resolver terbukti cepat (RTT <50 ms): ramp agresif
         * +25%. RTT seluler sedang +10%/500ms. RTT ewma >700 ms
         * (by.U rata-rata 819 ms): ramp +5% saja — sinyal loss
         * baru tiba sesudah query kedaluwarsa 2 dtk, jadi ramp
         * +10% sempat naik ~46% (4 penyesuaian) sebelum loss
         * pertama terlihat dan membanjiri resolver ke penalty
         * box (lapangan 2026-12-16 sesudah potongan bloat
         * dicabut: unacked/retrans meledak, ping bengkak).
         * +5% tetap jauh di atas kunci lantai 20 era bloat,
         * tapi memberi sinyal loss waktu mengejar. Ramp +20%
         * dan QPS awal 40 pernah membunuh handshake tunnel 2
         * di test_carrier_e2e — jangan naikkan. */
        double ramp = p->rtt_ewma_ms < 50 ? 1.25
                    : p->rtt_ewma_ms > 700 ? 1.05 : 1.10;
        p->qps = clampd(p->qps * ramp + 1.0, p->qps_min, p->qps_max);
    } else {
        /* Bersih biasa: naik pelan +5% + 1 QPS. */
        p->qps = clampd(p->qps * 1.05 + 1.0, p->qps_min, p->qps_max);
    }
    if (p->learned_max > 0 && now_ms < p->learned_until_ms &&
        p->qps > p->learned_max)
        p->qps = p->learned_max < p->qps_min ? p->qps_min : p->learned_max;
    p->sent = 0;
    p->results = 0;
    p->lost = 0;
    p->last_adj_ms = now_ms;
    /* rtt_min jangan membeku seumur sesi: RTT terbaik sesaat di awal
     * membuat rasio bloat selamanya tinggi sesudah jalur berubah.
     * Luruhkan 2% per penyesuaian menuju ewma (tidak melewatinya). */
    if (p->rtt_min_ms > 0 && p->rtt_ewma_ms > p->rtt_min_ms) {
        double decayed = p->rtt_min_ms * 1.02 + 1.0;
        p->rtt_min_ms = decayed < p->rtt_ewma_ms ? decayed : p->rtt_ewma_ms;
    }
}

void pacer_shared_init(embeng_pacer_shared *sp, double qps_awal,
                       double qps_min, double qps_max, double burst,
                       uint64_t now_ms) {
    pthread_mutex_lock(&sp->mu);
    if (!sp->initialized) {
        pacer_init(&sp->pacer, qps_awal, qps_min, qps_max, burst, now_ms);
        sp->initialized = 1;
    } else {
        sp->pacer.qps_max = qps_max;
        if (sp->pacer.qps > qps_max) sp->pacer.qps = qps_max;
    }
    sp->users++;
    pthread_mutex_unlock(&sp->mu);
}
void pacer_shared_set_max(embeng_pacer_shared *sp, double qps_max) {
    pthread_mutex_lock(&sp->mu);
    if (sp->initialized) {
        sp->pacer.qps_max = qps_max;
        if (sp->pacer.qps > qps_max) sp->pacer.qps = qps_max;
    }
    pthread_mutex_unlock(&sp->mu);
}
int pacer_shared_try_send(embeng_pacer_shared *sp, uint64_t now_ms) {
    pthread_mutex_lock(&sp->mu);
    int ok = sp->initialized && pacer_try_send(&sp->pacer, now_ms);
    pthread_mutex_unlock(&sp->mu);
    return ok;
}
int pacer_shared_try_send_reserve(embeng_pacer_shared *sp, uint64_t now_ms,
                                  double reserve) {
    pthread_mutex_lock(&sp->mu);
    int ok = sp->initialized &&
             pacer_try_send_reserve(&sp->pacer, now_ms, reserve);
    pthread_mutex_unlock(&sp->mu);
    return ok;
}
void pacer_shared_refund(embeng_pacer_shared *sp) {
    pthread_mutex_lock(&sp->mu);
    if (sp->initialized) pacer_refund(&sp->pacer);
    pthread_mutex_unlock(&sp->mu);
}
void pacer_shared_on_result(embeng_pacer_shared *sp, int rtt_ms,
                            uint64_t now_ms) {
    pthread_mutex_lock(&sp->mu);
    if (sp->initialized) pacer_on_result(&sp->pacer, rtt_ms, now_ms);
    pthread_mutex_unlock(&sp->mu);
}
void pacer_shared_on_refused(embeng_pacer_shared *sp, uint64_t now_ms) {
    pthread_mutex_lock(&sp->mu);
    if (sp->initialized) pacer_on_refused(&sp->pacer, now_ms);
    pthread_mutex_unlock(&sp->mu);
}
double pacer_shared_qps(embeng_pacer_shared *sp) {
    pthread_mutex_lock(&sp->mu);
    double qps = sp->initialized ? sp->pacer.qps : 0;
    pthread_mutex_unlock(&sp->mu);
    return qps;
}
double pacer_shared_rtt_ewma(embeng_pacer_shared *sp) {
    pthread_mutex_lock(&sp->mu);
    double v = sp->initialized ? sp->pacer.rtt_ewma_ms : 0;
    pthread_mutex_unlock(&sp->mu);
    return v;
}
int pacer_shared_users(embeng_pacer_shared *sp) {
    pthread_mutex_lock(&sp->mu);
    int users = sp->users;
    pthread_mutex_unlock(&sp->mu);
    return users;
}
void pacer_shared_release(embeng_pacer_shared *sp) {
    pthread_mutex_lock(&sp->mu);
    if (sp->users > 0) sp->users--;
    /* Pengguna terakhir pergi = proses/sesi berikutnya mulai dari
     * keadaan segar. Dulu qps runtuh/learned_max/rtt_min basi
     * bertahan seumur proses dan menghukum reconnect berikutnya
     * (regresi handshake 2026-12-15). */
    if (sp->users == 0) sp->initialized = 0;
    pthread_mutex_unlock(&sp->mu);
}
