#define _POSIX_C_SOURCE 200809L
#include "dnstt_kcp_stream.h"
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <time.h>
struct dnstt_kcp_stream {
    dnstt_kcp *kcp;
    pthread_mutex_t mu;      /* melindungi kcp + buffer */
    pthread_cond_t cond;     /* data baru di buffer */
    uint32_t read_deadline_ms; /* 0 = tanpa batas (jam monotonik absolut) */
    uint8_t *buf; size_t buf_len, buf_cap, buf_off;
    pthread_t pump;
    volatile int dead;
};
static void *pump_main(void *arg) {
    dnstt_kcp_stream *ks = arg;
    uint8_t tmp[65536];
    while (!ks->dead) {
        pthread_mutex_lock(&ks->mu);
        dnstt_kcp_update(ks->kcp, dnstt_now_ms());
        for (;;) {
            int n = dnstt_kcp_recv(ks->kcp, tmp, sizeof tmp);
            if (n < 0) break;
            if (n > 0) {
                if (ks->buf_off > 0 && ks->buf_off == ks->buf_len) ks->buf_off = ks->buf_len = 0;
                if (ks->buf_len + (size_t)n > ks->buf_cap) {
                    if (ks->buf_off > 0) { memmove(ks->buf, ks->buf + ks->buf_off, ks->buf_len - ks->buf_off); ks->buf_len -= ks->buf_off; ks->buf_off = 0; }
                    size_t nc = ks->buf_cap ? ks->buf_cap : 65536;
                    while (nc < ks->buf_len + (size_t)n) nc *= 2;
                    uint8_t *nb = realloc(ks->buf, nc);
                    if (!nb) break;
                    ks->buf = nb; ks->buf_cap = nc;
                }
                memcpy(ks->buf + ks->buf_len, tmp, (size_t)n); ks->buf_len += (size_t)n;
                pthread_cond_broadcast(&ks->cond);
            }
        }
        pthread_mutex_unlock(&ks->mu);
        struct timespec ts = { 0, 5 * 1000 * 1000 }; /* 5 ms */
        nanosleep(&ts, NULL);
    }
    return NULL;
}
dnstt_kcp_stream *dnstt_kcp_stream_new(uint32_t conv, int mtu, dnstt_kcp_output_fn out, void *user) {
    dnstt_kcp_stream *ks = calloc(1, sizeof *ks);
    if (!ks) return NULL;
    ks->kcp = dnstt_kcp_new(conv, mtu, out, user);
    if (!ks->kcp) { free(ks); return NULL; }
    pthread_mutex_init(&ks->mu, NULL);
    pthread_cond_init(&ks->cond, NULL);
    if (pthread_create(&ks->pump, NULL, pump_main, ks) != 0) { dnstt_kcp_free(ks->kcp); free(ks); return NULL; }
    return ks;
}
int dnstt_kcp_stream_input(dnstt_kcp_stream *ks, const uint8_t *pkt, size_t len) {
    pthread_mutex_lock(&ks->mu);
    int rc = dnstt_kcp_input(ks->kcp, pkt, len);
    /* Flush langsung (saran Gemini, 2026-12-10): input baru (data/ACK)
     * biasanya menghasilkan balasan KCP (ACK + data downlink/uplink) —
     * dorong SEKARANG supaya langsung numpang balasan DNS/query
     * berikutnya, tanpa nunggu pompa update (~5 ms). Dipakai client
     * (feed_cb, sesi) DAN server (query handler) karena keduanya
     * lewat fungsi ini. */
    dnstt_kcp_flush(ks->kcp);
    /* Bangunkan penulis yang menunggu backpressure: ACK yang masuk
     * membebaskan jendela kirim. (Pembaca yang menunggu data juga
     * terbangun, tapi mereka cek ulang buffer dan tidur lagi.) */
    pthread_cond_broadcast(&ks->cond);
    pthread_mutex_unlock(&ks->mu);
    return rc;
}
/* Backpressure ks_write mengikuti jendela KCP global
 * (dnstt_kcp_window(): bawaan 512 ala HC, bisa 1024/2048 — lihat
 * dnstt_kcp.c untuk sejarah angkanya). Gerbangnya memakai segmen
 * PENDING (antre + terkirim belum ter-ACK), bukan unacked saja:
 * bila jendela lawan lebih kecil (mis. server maksimum melayani
 * client bawaan, atau client besar melawan server lama), unacked
 * mentok di jendela lawan dan tidak pernah mencapai jendela kita,
 * jadi gerbang unacked saja membiarkan snd_queue tumbuh tanpa batas.
 * Pending selalu terbatas di sekitar jendela kita (+ satu chunk). */
static int ks_write(void *ctx, const uint8_t *buf, size_t len) {
    dnstt_kcp_stream *ks = ctx;
    size_t off = 0;
    while (off < len) {
        pthread_mutex_lock(&ks->mu);
        /* Backpressure (2026-12-09): jangan antre chunk baru kalau
         * jendela kirim sudah penuh (segmen pending >= window).
         * Penulis Go (kcp-go) diblokir dalam kondisi ini;
         * tanpa ini server menumpuk ratusan segmen sekaligus dan
         * client tak keburu ACK. Tunggu di cond (dibangunkan input
         * saat ACK datang, atau timeout 15 ms) sambil melepas mutex;
         * cek dead tiap bangun supaya tidak gantung. */
        for (;;) {
            if (dnstt_kcp_pending(ks->kcp) < (uint32_t)dnstt_kcp_window()) break;
            if (ks->dead) { pthread_mutex_unlock(&ks->mu); return -1; }
            /* timedwait pakai jam realtime absolut (lihat ks_read). */
            struct timespec rt; clock_gettime(CLOCK_REALTIME, &rt);
            rt.tv_nsec += 15 * 1000000L;
            if (rt.tv_nsec >= 1000000000L) { rt.tv_sec++; rt.tv_nsec -= 1000000000L; }
            pthread_cond_timedwait(&ks->cond, &ks->mu, &rt);
        }
        if (ks->dead) { pthread_mutex_unlock(&ks->mu); return -1; }
        /* dnstt_kcp_send sudah memotong per <= 127*mss supaya satu
         * panggilan ikcp_send tidak pernah butuh >= 128 segmen
         * (ikcp_send menolaknya dengan -2; di MTU 50, mss 26, tulis
         * 4112 byte butuh 159 segmen -> macet selamanya bila tidak
         * dipotong). Potong 60000 di sini hanya batas atas chunk. */
        size_t chunk = len - off > 60000 ? 60000 : len - off;
        int rc = dnstt_kcp_send(ks->kcp, buf + off, chunk);
        if (rc == 0 || rc > 0) { dnstt_kcp_update(ks->kcp, dnstt_now_ms()); pthread_mutex_unlock(&ks->mu); off += chunk; }
        else { pthread_mutex_unlock(&ks->mu); struct timespec ts = { 0, 2 * 1000 * 1000 }; nanosleep(&ts, NULL); if (ks->dead) return -1; }
    }
    return 0;
}
static int ks_read(void *ctx, uint8_t *buf, size_t len) {
    dnstt_kcp_stream *ks = ctx;
    size_t off = 0;
    pthread_mutex_lock(&ks->mu);
    while (off < len) {
        size_t avail = ks->buf_len - ks->buf_off;
        if (avail > 0) {
            size_t take = avail < (len - off) ? avail : (len - off);
            memcpy(buf + off, ks->buf + ks->buf_off, take);
            ks->buf_off += take; off += take;
            continue;
        }
        if (ks->dead) { pthread_mutex_unlock(&ks->mu); return -1; }
        if (ks->read_deadline_ms) {
            /* timedwait pakai jam realtime absolut; deadline kita
             * monotonik, jadi konversi sisa waktunya ke realtime. */
            uint32_t now = dnstt_now_ms();
            if ((int32_t)(now - ks->read_deadline_ms) >= 0) { pthread_mutex_unlock(&ks->mu); return -1; }
            uint32_t remain = ks->read_deadline_ms - now;
            struct timespec rt; clock_gettime(CLOCK_REALTIME, &rt);
            rt.tv_sec += remain / 1000;
            rt.tv_nsec += (long)(remain % 1000) * 1000000L;
            if (rt.tv_nsec >= 1000000000L) { rt.tv_sec++; rt.tv_nsec -= 1000000000L; }
            pthread_cond_timedwait(&ks->cond, &ks->mu, &rt);
            continue;  /* loop lagi: cek data, lalu deadline */
        }
        pthread_cond_wait(&ks->cond, &ks->mu);
    }
    pthread_mutex_unlock(&ks->mu);
    return 0;
}
void dnstt_kcp_stream_set_read_deadline(dnstt_kcp_stream *ks, uint32_t deadline_ms) {
    if (!ks) return;
    pthread_mutex_lock(&ks->mu);
    ks->read_deadline_ms = deadline_ms;
    pthread_cond_broadcast(&ks->cond);   /* bangunkan pembaca yang menunggu */
    pthread_mutex_unlock(&ks->mu);
}
void dnstt_kcp_stream_stats(dnstt_kcp_stream *ks, uint32_t *unacked, uint32_t *retrans) {
    if (!ks) { if (unacked) *unacked = 0; if (retrans) *retrans = 0; return; }
    pthread_mutex_lock(&ks->mu);
    dnstt_kcp_stats(ks->kcp, unacked, retrans);
    pthread_mutex_unlock(&ks->mu);
}

dnstt_io dnstt_kcp_stream_io(dnstt_kcp_stream *ks) {
    dnstt_io io = { ks, ks_write, ks_read };
    return io;
}
void dnstt_kcp_stream_kill(dnstt_kcp_stream *ks) {
    if (!ks) return;
    ks->dead = 1;
    /* Bangunkan pembaca yang menunggu di ks_read (dan penulis di
     * ks_write): mereka melihat dead dan keluar dengan error. Pompa
     * internal keluar sendiri dari loop-nya (cek dead tiap <=5 ms)
     * dan di-join oleh dnstt_kcp_stream_free nanti — di sini TIDAK
     * di-join dan TIDAK ada memori yang dibebaskan. */
    pthread_mutex_lock(&ks->mu); pthread_cond_broadcast(&ks->cond); pthread_mutex_unlock(&ks->mu);
}
void dnstt_kcp_stream_free(dnstt_kcp_stream *ks) {
    if (!ks) return;
    ks->dead = 1;
    pthread_mutex_lock(&ks->mu); pthread_cond_broadcast(&ks->cond); pthread_mutex_unlock(&ks->mu);
    /* Join dulu thread pompa: tanpa ini pompa bisa masih menyentuh
     * ks->kcp/ks->buf saat memori dibebaskan (use-after-free, terutama
     * di server yang membunuh sesi sambil proses terus berjalan).
     * Pompa memeriksa `dead` tiap <=5 ms, jadi join selalu selesai. */
    pthread_join(ks->pump, NULL);
    dnstt_kcp_free(ks->kcp);
    free(ks->buf);
    free(ks);
}
