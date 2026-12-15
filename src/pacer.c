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
    p->tokens = burst;
    p->last_ms = now_ms;
    p->rtt_ewma_ms = 0;
    p->rtt_min_ms = 0;
    p->sent = 0;
    p->results = 0;
    p->lost = 0;
    p->last_adj_ms = now_ms;
}

static void refill(embeng_pacer *p, uint64_t now_ms) {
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

uint32_t pacer_wait_ms(embeng_pacer *p, uint64_t now_ms) {
    refill(p, now_ms);
    if (p->tokens >= 1.0) return 0;
    double need = (1.0 - p->tokens) / p->qps; /* detik */
    return (uint32_t)(need * 1000.0) + 1;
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
    if (total < 8) return;
    double loss = total ? (double)p->lost / (double)total : 0;
    double bloat = (p->rtt_min_ms > 0)
        ? p->rtt_ewma_ms / p->rtt_min_ms : 1.0;

    /* Bloat hanya bila RTT mutlak juga besar: RTT DNS normal
     * 100-500 ms, rasio saja gampang memotong QPS sampai lantai
     * padahal antrean sendiri yang menaikkan RTT. */
    if (loss > 0.10 || (bloat > 3.0 && p->rtt_ewma_ms > 1000)) {
        /* Jalur ditahan operator: potong 30%. */
        p->qps = clampd(p->qps * 0.70, p->qps_min, p->qps_max);
    } else if (loss > 0.03 || (bloat > 2.0 && p->rtt_ewma_ms > 700)) {
        p->qps = clampd(p->qps * 0.90, p->qps_min, p->qps_max);
    } else {
        /* Bersih: naik pelan +5% + 1 QPS. */
        p->qps = clampd(p->qps * 1.05 + 1.0, p->qps_min, p->qps_max);
    }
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
