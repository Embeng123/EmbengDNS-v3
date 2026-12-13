#define _POSIX_C_SOURCE 199309L
#include "dnstt_kcp.h"
#include "../third_party/kcp/ikcp.h"
#include <string.h>
#include <stdlib.h>
#include <time.h>
#include <stdatomic.h>

struct dnstt_kcp { ikcpcb *kcp; dnstt_kcp_output_fn out; void *user; };

/* Jendela KCP global (segmen): bawaan 512 = perilaku sebelum setelan
 * jendela kirim ada. Client menaikkannya lewat flag netral -w (pengali
 * 1/2/4), server menetapkannya ke maksimum sebelum sesi dibuat.
 * Atomik karena ks_write membaca getter dari thread penulis sementara
 * setter dipanggil dari thread utama sebelum sesi dibuat. */
static _Atomic int g_kcp_window = 512;

int dnstt_kcp_set_window(int window) {
    if (window != 512 && window != 1024 && window != 2048) return -1;
    atomic_store(&g_kcp_window, window);
    return 0;
}
int dnstt_kcp_window(void) { return atomic_load(&g_kcp_window); }

int dnstt_kcp_mtu_for_domain(const char *domain) {
    int capacity = 255 - 1; /* total 255 oktet - null terminator */
    const char *p = domain;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t l = dot ? (size_t)(dot - p) : strlen(p);
        capacity -= (int)l + 1;
        if (!dot) break;
        p = dot + 1;
    }
    capacity = capacity * 63 / 64;
    capacity = capacity * 5 / 8;
    int mtu = capacity - 8 - 1 - 3 - 1; /* clientID + lenpad prefix + padding(3) + len prefix */
    return mtu < 80 ? -1 : mtu;
}

static int kcp_output(const char *buf, int len, ikcpcb *kcp, void *user) {
    (void)kcp;
    dnstt_kcp *s = user;
    return s->out((const uint8_t *)buf, (size_t)len, s->user);
}

dnstt_kcp *dnstt_kcp_new(uint32_t conv, int mtu, dnstt_kcp_output_fn out, void *user) {
    dnstt_kcp *s = calloc(1, sizeof *s);
    if (!s) return NULL;
    s->out = out; s->user = user;
    s->kcp = ikcp_create(conv, s);
    if (!s->kcp) { free(s); return NULL; }
    ikcp_setoutput(s->kcp, kcp_output);
    s->kcp->stream = 1;                       /* SetStreamMode(true) */
    ikcp_nodelay(s->kcp, 1, 10, 2, 1);        /* Turbo (saran Gemini, 2026-12-10): nodelay 1 = kirim langsung tanpa nunggu, latency kecil; interval 10, resend 2 = fast retransmit (segmen dikirim ulang setelah 2 ACK duplikat, tanpa nunggu RTO berlipat), nc 1 = cwnd mati. Dulu nodelay 0 (ikut DNSTT Go ori SetNoDelay(0,0,2,1)) — di pipa DNS kecil yang lossy, nodelay 1 dicoba biar lebih responsif. Resend 0 dulu (fast retransmit mati) terbukti bikin ping bengkak (tes by.U 2026-12-09 09:34: Ping 14297 ms, retrans 3087). */
    { int w = dnstt_kcp_window();
      ikcp_wndsize(s->kcp, w, w); }           /* Jendela dari dnstt_kcp_set_window: bawaan 512 ala HC (kcpWindow 512 di config HC), bisa 1024/2048 untuk mode record besar (CAA/URI) di jalur cepat. Sejarah 512: dulu 512 + MTU 400 (tes by.U 2026-12-09 08:54) jelek banget (unacked mentok 512, retrans 3055, ~2 KB/s) — tapi waktu itu balasan DNS kecil jadi segmennya banyak; dengan MTU server 932 data yang sama butuh segmen ~2,3x lebih sedikit. Jendela lebih besar hanya menolong bila segmennya besar DAN RTT/loss mengizinkan; di jalur kecil/lossy (by.U) tetap 512. snd=rcv=w: pengirim dibatasi ikcp_flush ke min(snd_wnd, rmt_wnd lawan), jadi menaikkan sisi server saja tidak memaksa client kecil menerima lebih dari iklan rcv window-nya. */
    if (ikcp_setmtu(s->kcp, mtu) < 0) { ikcp_release(s->kcp); free(s); return NULL; }
    return s;
}

void dnstt_kcp_free(dnstt_kcp *s) { if (s) { ikcp_release(s->kcp); free(s); } }
int dnstt_kcp_send(dnstt_kcp *s, const uint8_t *buf, size_t len) {
    /* ikcp_send menolak SATU panggilan yang butuh >= 128 segmen
     * (IKCP_WND_RCV di ikcp.c): bila mss kecil (MTU 50 -> mss 26),
     * satu chunk Noise 4112 byte butuh 159 segmen dan selalu -2.
     * Pemanggil yang me-retry tanpa mengecilkan potongan (ks_write)
     * macet selamanya — inilah yang membuat echo 20 KB mode A 0 byte
     * setelah MTU sesi A mengecil ke 50 (lantai EDNS 512). Potong di
     * sini, satu-satunya pintu ke ikcp_send, menjadi <= 127*mss per
     * panggilan supaya count selalu < 128. Kembalikan len penuh bila
     * semua potongan sukses (kontrak ks_write: rc>0 = chunk penuh
     * terkirim), -2 bila ada yang gagal. */
    int mss = s->kcp->mss;
    if (mss <= 0) return -2;
    size_t maxchunk = (size_t)127 * (size_t)mss;
    size_t off = 0;
    while (off < len) {
        size_t chunk = len - off > maxchunk ? maxchunk : len - off;
        int rc = ikcp_send(s->kcp, (const char *)buf + off, (int)chunk);
        if (rc <= 0) return -2;   /* 0 = tidak ada kemajuan: jangan spin */
        off += (size_t)rc;         /* rc == chunk selalu (count < 128) */
    }
    return (int)len;
}
int dnstt_kcp_recv(dnstt_kcp *s, uint8_t *buf, size_t cap) { return ikcp_recv(s->kcp, (char *)buf, (int)cap); }
int dnstt_kcp_input(dnstt_kcp *s, const uint8_t *pkt, size_t len) { return ikcp_input(s->kcp, (const char *)pkt, (long)len); }
void dnstt_kcp_update(dnstt_kcp *s, uint32_t now_ms) { ikcp_update(s->kcp, now_ms); }
/* Flush langsung (saran Gemini, 2026-12-10): dorong semua segmen/ACK yang
 * tertunda ke output SEKARANG, tanpa nunggu siklus ikcp_update berikutnya
 * (pompa memanggil update tiap ~5 ms; tanpa flush, data downlink bisa
 * nunggu sampai 5 ms sebelum numpang balasan DNS). Dipanggil dari
 * dnstt_kcp_stream_input, masih di bawah mutex stream — aman karena
 * output server cuma antre ke queue (dq_mu, urutan kunci konsisten:
 * tab_mu -> ks->mu -> dq_mu) dan output client cuma kirim query UDP
 * (send_mu, tidak pernah dipegang saat input). */
void dnstt_kcp_flush(dnstt_kcp *s) { ikcp_flush(s->kcp); }
void dnstt_kcp_stats(dnstt_kcp *s, uint32_t *unacked, uint32_t *retrans) {
    if (unacked) *unacked = s ? (uint32_t)(s->kcp->snd_nxt - s->kcp->snd_una) : 0;
    if (retrans) *retrans = s ? s->kcp->xmit : 0;
}

uint32_t dnstt_kcp_pending(dnstt_kcp *s) {
    if (!s) return 0;
    int n = ikcp_waitsnd(s->kcp);   /* nsnd_buf + nsnd_que */
    return n > 0 ? (uint32_t)n : 0;
}

uint32_t dnstt_now_ms(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint32_t)(ts.tv_sec * 1000 + ts.tv_nsec / 1000000);
}
