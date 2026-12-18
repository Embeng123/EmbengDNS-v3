#define _POSIX_C_SOURCE 200809L
#include "dnstt_enet.h"
#include "dnstt_psk.h"
#include "enet_vsock.h"
#include "pacer.h"
#include <enet/enet.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* Overhead wire: conv4 + tipe1 + len2 + counter4 + tag16 = 27.
 * Len eksplisit: mode NS downstream menggabungkan paket mentah
 * dalam satu respons, penerima harus bisa memisahkannya. */
#define WIRE_OVERHEAD 27
#define HDR_LEN 5 /* tipe1 + gen4 di payload kanal */
#define WRITE_CHUNK 48 /* Unit HOL: chunk reliable all-or-nothing.
                          * 1024 B = 15-20 fragmen (peer MTU 80-99 mode
                          * by.U), satu fragmen hilang memblokir 1 KB +
                          * chunk berikut di channel (unacked99/retrans172
                          * lapangan PR28). 192 B = 2-3 fragmen. */
/* Backpressure nyata (audit 2026-12-16): ambang lama 1 MB tidak
 * pernah tercapai karena reliableDataInTransit dibatasi window
 * <=48 KB — fragmen belum terkirim menumpuk tanpa cap di
 * outgoingSendReliableCommands, stream buka Telegram antre di
 * belakang bulk browser puluhan detik. Ambang kini relatif
 * window: clamp(2x windowSize, 16 KB, 96 KB), in_transit
 * menghitung antrean reliable yang belum terkirim juga. */
#define RECV_BUF_MAX (4 * 1024 * 1024)
#define OUTQ_MAX 256 /* dulu 32: pada ribuan query/detik antrean 32
                      * membuang paket ENet sendiri sebelum pacer
                      * sempat mengirimnya (retransmit = buang budget
                      * DNS). 256 paket kecil ~33 KB per sesi. */

uint32_t dnstt_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint32_t)(ts.tv_sec * 1000 + ts.tv_nsec / 1000000);
}
int dnstt_enet_mtu_for_domain(const char *domain) {
    int capacity = 255 - 1;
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
    int mtu = capacity - 8 - 1 - 3 - 1;
    return mtu < 80 ? -1 : mtu;
}
static _Atomic int g_pace_mult = 1;
static _Atomic int g_tunnel_count = 2;
static embeng_pacer_shared g_client_pacer = {
    .mu = PTHREAD_MUTEX_INITIALIZER
};
static double client_pace_ceiling(void) {
    /* Plafon agregat = 240 QPS x pengali window x jumlah tunnel
     * (sama seperti jumlah plafon lama), tapi dikendalikan SATU
     * AIMD bersama. Preset Maksimal (7 tunnel, 4x) = 6.720 QPS:
     * cukup untuk ~20 Mbps TXT 1.101 B/respons (~2.270 resp/s)
     * bila resolver/operator sanggup; AIMD mundur tegas bila
     * loss naik, jadi plafon tinggi bukan berarti memaksa. */
    return 240.0 * atomic_load(&g_pace_mult) * atomic_load(&g_tunnel_count);
}
int dnstt_enet_set_pace_mult(int mult) {
    if (mult != 1 && mult != 2 && mult != 4) return -1;
    atomic_store(&g_pace_mult, mult);
    pacer_shared_set_max(&g_client_pacer, client_pace_ceiling());
    return 0;
}
int dnstt_enet_set_tunnel_count(int n) {
    if (n < 1 || n > 7) return -1;
    atomic_store(&g_tunnel_count, n);
    pacer_shared_set_max(&g_client_pacer, client_pace_ceiling());
    return 0;
}

typedef struct out_node { uint8_t *data; size_t len; int prio; struct out_node *next; } out_node;
/* Slot kanal tetap; handle yang diserahkan ke aplikasi adalah
 * wrapper heap yang menangkap generasi. Dulu aplikasi memegang
 * pointer slot langsung: slot bebas+dipakai ulang membuat thread
 * lama membaca/menulis/menutup stream generasi baru (ABA,
 * lapangan 2026-12-16 CONNECT ok payload reset). Slot hanya
 * boleh dipakai ulang bila app_refs==0 (semua handle dilepas). */
typedef struct stream_slot {
    dnstt_enet_session *sess;
    int channel;
    uint32_t gen;
    int used;
    int accepted;
    int queued;        /* sedang di accept_q (anti antre ganda) */
    int app_refs;      /* handle hidup yang menunjuk slot ini */
    int fin_sent, fin_recv;
    int recv_error;
    uint8_t *buf; size_t buf_len, buf_cap, buf_off; uint64_t rx_total, fwd_total;
} stream_slot;
struct dnstt_enet_stream {
    stream_slot *slot;
    uint32_t gen;      /* generasi saat handle dibuat */
    atomic_int refs;
};
struct dnstt_enet_session {
    uint32_t conv;
    int mtu;           /* budget wire */
    int is_server;
    dnstt_enet_output_fn out;
    dnstt_enet_batch_output_fn batch_out;
    size_t batch_max_units;
    void *user;
    ENetHost *host;
    ENetPeer *peer;
    dnstt_psk_pkt *psk;
    uint8_t hello[DNSTT_PSK_HELLO_LEN]; /* client: hello kita; server: reply kita */
    int hs_state;      /* 0 belum, 1 hello terkirim/menunggu, 2 PSK siap */
    int connected;
    volatile int dead;
    pthread_t svc_thread;
    int svc_started;
    pthread_mutex_t mu;       /* state aliran + handshake */
    pthread_cond_t cond;
    pthread_mutex_t enet_mu;  /* semua panggilan ENet */
    pthread_mutex_t pace_mu;
    pthread_mutex_t psk_mu;   /* pointer s->psk + re-key atomik */
    pthread_cond_t svc_cond;  /* bangunkan thread servis saat antrean/input masuk */
    int response_budget;      /* byte payload downstream per respons DNS (buat window) */
    int down_mtu;             /* server: MTU ENet downstream asimetris target */
    uint8_t last_salt_s[16]; int last_salt_s_valid;
    pthread_mutex_t flush_mu; /* serialisasi batch svc vs poll */
    pthread_mutex_t write_mu; /* admisi chunk atomik antar-writer */
    embeng_pacer pacer;
    uint32_t pace_last_sent, pace_last_lost; /* statistik ENet server */
    out_node *out_head, *out_tail;
    int out_count;
    stream_slot streams[DNSTT_ENET_MAX_STREAMS];
    stream_slot *accept_q[DNSTT_ENET_MAX_STREAMS + 1]; /* +1: ring tidak membuang slot terakhir */
    int accept_head, accept_tail;
    uint32_t next_gen;
    int next_channel;  /* kursor alokasi kanal (round-robin) */
    uint8_t srv_hello[DNSTT_PSK_HELLO_LEN];
    int srv_hello_ready;
};

/* ----- antrean keluar (pacer gate) ----- */
static int outq_push_prio(dnstt_enet_session *s, const uint8_t *pkt, size_t len, int prio) {
    out_node *n = malloc(sizeof *n);
    if (!n) return -1;
    n->data = malloc(len ? len : 1);
    if (!n->data) { free(n); return -1; }
    memcpy(n->data, pkt, len); n->len = len; n->prio = prio; n->next = NULL;
    pthread_mutex_lock(&s->pace_mu);
    if (s->out_count >= OUTQ_MAX) {
        /* Penuh + paket prioritas (ACK pure-control): evict paket
         * data tertua — data retransmit, ACK hilang = window
         * macet. */
        out_node **pp = &s->out_head;
        while (*pp && (*pp)->prio) pp = &(*pp)->next;
        if (!prio || !*pp) {
            pthread_mutex_unlock(&s->pace_mu);
            free(n->data); free(n);
            return -1; /* penuh: paket hilang, ENet retransmit */
        }
        out_node *dead = *pp; *pp = dead->next;
        if (s->out_tail == dead) {
            s->out_tail = s->out_head;
            while (s->out_tail && s->out_tail->next) s->out_tail = s->out_tail->next;
        }
        free(dead->data); free(dead); s->out_count--;
    }
    /* FIFO murni (reorder ACK di depan data memecah echo TCP
     * test_dgram_server 2026-12-16): prio hanya untuk eviction
     * saat penuh + bypass token bila sudah di kepala. */
    if (len <= 128) { out_node **pp = &s->out_head; while (*pp && (*pp)->len <= 128) pp = &(*pp)->next; n->next = *pp; *pp = n; if (!n->next) s->out_tail = n; } else if (s->out_tail) { s->out_tail->next = n; s->out_tail = n; } else { s->out_head = s->out_tail = n; }
    s->out_count++;
    pthread_mutex_unlock(&s->pace_mu);
    pthread_mutex_lock(&s->mu);
    pthread_cond_signal(&s->svc_cond);
    pthread_mutex_unlock(&s->mu);
    return 0;
}
void dnstt_enet_set_batch_output(dnstt_enet_session *s,
                                 dnstt_enet_batch_output_fn fn,
                                 size_t max_unit_bytes) {
    if (!s) return;
    pthread_mutex_lock(&s->pace_mu);
    s->batch_out = fn;
    s->batch_max_units = max_unit_bytes;
    pthread_mutex_unlock(&s->pace_mu);
}

/* Kirim SATU batch antrean. flush_mu sudah terkunci pemanggil.
 * consume_token hanya relevan sesudah connected; sebelum itu
 * pacer tidak menggerbang CONNECT/ACK. Return seperti
 * dnstt_enet_flush_queued. */
static int outq_flush_one_locked(dnstt_enet_session *s, int consume_token) {
    out_node *batch[OUTQ_MAX];
    const uint8_t *pkts[OUTQ_MAX];
    size_t lens[OUTQ_MAX];
    size_t count = 0, units = 0;
    dnstt_enet_batch_output_fn batch_out;
    pthread_mutex_lock(&s->pace_mu);
    if (!s->out_head) {
        pthread_mutex_unlock(&s->pace_mu);
        return 0;
    }
    /* Paket kontrol kecil (ACK ENet ~<=64 B) bypass token:
     * menggerbang ACK di qps lantai membuat downstream tidak
     * pernah ter-ACK, retransmit membanjiri antrean, stream
     * macet total (test_dgram_server qps<=30). Laju ACK dibatasi
     * alami oleh laju data masuk. */
    int token_consumed = 0;
    if (consume_token && s->connected && !s->is_server &&
        !s->out_head->prio && s->out_head->len > 96) {
        /* Client: satu token pacer bersama untuk semua tunnel.
         * Server: TIDAK mengerem (prinsip Slipstream) — output
         * server hanya masuk antrean downstream; yang membatasi
         * laju wire adalah query client yang datang. Pacer server
         * lama membuang paket di outq 32 sebelum sempat antre. */
        pthread_mutex_unlock(&s->pace_mu);
        if (!pacer_shared_try_send(&g_client_pacer, dnstt_now_ms())) {
            /* Token habis dan kepala antrean data: ACK pure-control
             * di belakangnya TIDAK boleh ikut tertahan — ACK yang
             * telat menutup window downstream server sesudah burst
             * pertama (lapangan 2026-12-16 mode HTTPS: ServerHello
             * tiba, sertifikat 3-4 KB macet). Hanya paket prio
             * (ACK/CONNECT murni, tanpa data) yang boleh menyalip;
             * urutan data tidak berubah. Reorder paket kecil/data
             * pernah memecah echo — ini bukan itu. */
            pthread_mutex_lock(&s->pace_mu);
            out_node **pp = &s->out_head;
            while (*pp && !(*pp)->prio) pp = &(*pp)->next;
            if (!*pp) { pthread_mutex_unlock(&s->pace_mu); return -2; }
            out_node *ack = *pp;
            *pp = ack->next;
            if (s->out_tail == ack) {
                s->out_tail = s->out_head;
                while (s->out_tail && s->out_tail->next)
                    s->out_tail = s->out_tail->next;
            }
            s->out_count--;
            pthread_mutex_unlock(&s->pace_mu);
            const uint8_t *ap[1] = { ack->data };
            size_t al[1] = { ack->len };
            dnstt_enet_batch_output_fn bo;
            pthread_mutex_lock(&s->pace_mu);
            bo = s->batch_out;
            pthread_mutex_unlock(&s->pace_mu);
            int arc = bo ? bo(ap, al, 1, s->user)
                         : s->out(ack->data, ack->len, s->user);
            if (arc != 0) {
                /* In-flight penuh: kembalikan ke kepala. */
                pthread_mutex_lock(&s->pace_mu);
                ack->next = s->out_head;
                s->out_head = ack;
                if (!s->out_tail) s->out_tail = ack;
                s->out_count++;
                pthread_mutex_unlock(&s->pace_mu);
                return -1;
            }
            free(ack->data); free(ack);
            return 1;
        }
        pthread_mutex_lock(&s->pace_mu);
        if (!s->out_head) {
            pthread_mutex_unlock(&s->pace_mu);
            pacer_shared_refund(&g_client_pacer);
            return 0;
        }
        token_consumed = 1;
    }
    batch_out = s->batch_out;
    size_t max_units = s->batch_max_units;
    while (s->out_head && count < OUTQ_MAX) {
        out_node *n = s->out_head;
        size_t unit = 1 + n->len;
        if (count > 0 && (!batch_out || units + unit > max_units)) break;
        s->out_head = n->next;
        if (!s->out_head) s->out_tail = NULL;
        s->out_count--;
        batch[count] = n;
        pkts[count] = n->data;
        lens[count] = n->len;
        count++;
        units += unit;
        if (!batch_out) break;
    }
    pthread_mutex_unlock(&s->pace_mu);

    int rc = batch_out ? batch_out(pkts, lens, count, s->user)
                       : s->out(pkts[0], lens[0], s->user);
    if (rc != 0) {
        /* In-flight penuh / transport gagal: kembalikan seluruh
         * batch ke kepala antrean dengan urutan sama, dan token
         * di-refund — query tidak terkirim, jadi tidak boleh
         * memakan budget pacer. Dulu token hangus di sini dan
         * retry svc tiap ~3 ms membakar bucket selama in-flight
         * jenuh (RTT detik-an): saat slot bebas, pipeline hanya
         * refill 1 query/token baru dan ClientHello 22 fragmen
         * tidak pernah terkuras dalam 10 dtk. */
        pthread_mutex_lock(&s->pace_mu);
        for (size_t i = count; i-- > 0; ) {
            batch[i]->next = s->out_head;
            s->out_head = batch[i];
            if (!s->out_tail) s->out_tail = batch[i];
            s->out_count++;
        }
        pthread_mutex_unlock(&s->pace_mu);
        if (token_consumed) pacer_shared_refund(&g_client_pacer);
        return -1;
    }
    for (size_t i = 0; i < count; i++) {
        free(batch[i]->data);
        free(batch[i]);
    }
    return 1;
}

int dnstt_enet_flush_queued(dnstt_enet_session *s, int consume_token) {
    if (!s) return 0;
    pthread_mutex_lock(&s->flush_mu);
    int rc = outq_flush_one_locked(s, consume_token);
    pthread_mutex_unlock(&s->flush_mu);
    return rc;
}

/* Kirim antrean keluar sebatas token pacer. Handshake (tipe H)
 * tidak lewat sini — langsung, supaya connect tidak tertahan.
 * Client menggabungkan paket yang SUDAH antre ke satu query;
 * tidak ada jeda tunggu untuk mengisi batch. */
static void outq_flush(dnstt_enet_session *s) {
    pthread_mutex_lock(&s->flush_mu);
    while (outq_flush_one_locked(s, 1) == 1) {
        /* lanjut selama token + antrean masih ada */
    }
    pthread_mutex_unlock(&s->flush_mu);
}
int dnstt_enet_is_connected(dnstt_enet_session *s) {
    if (!s) return 0;
    pthread_mutex_lock(&s->mu);
    int c = s->connected;
    pthread_mutex_unlock(&s->mu);
    return c;
}
int dnstt_enet_pace_poll(dnstt_enet_session *s) {
    if (!s) return 1;
    if (s->is_server) return 1;
    /* Poll KOSONG menyisakan 2 token untuk paket data: saat QPS
     * runtuh ke lantai, poll timer + extra-poll dua tunnel bisa
     * menghabiskan semua token dan paket data (CONNECT/ACK/stream)
     * antre di outq — prioritas terbalik (regresi 2026-12-15). */
    return pacer_shared_try_send_reserve(&g_client_pacer, dnstt_now_ms(), 2.0);
}
double dnstt_enet_pace_qps(dnstt_enet_session *s) {
    if (!s || s->is_server) return 0;
    return pacer_shared_qps(&g_client_pacer);
}
double dnstt_enet_pace_rtt_ewma(dnstt_enet_session *s) {
    if (!s || s->is_server) return 0;
    return pacer_shared_rtt_ewma(&g_client_pacer);
}
void dnstt_enet_pace_result(dnstt_enet_session *s, int rtt_ms) {
    if (!s) return;
    if (!s->is_server) {
        pacer_shared_on_result(&g_client_pacer, rtt_ms, dnstt_now_ms());
        return;
    }
    pthread_mutex_lock(&s->pace_mu);
    pacer_on_result(&s->pacer, rtt_ms, dnstt_now_ms());
    pthread_mutex_unlock(&s->pace_mu);
}
void dnstt_enet_pace_refused(dnstt_enet_session *s) {
    if (!s || s->is_server) return;
    pacer_shared_on_refused(&g_client_pacer, dnstt_now_ms());
}
void dnstt_enet_set_response_budget(dnstt_enet_session *s, int bytes) {
    if (!s || bytes <= 0) return;
    pthread_mutex_lock(&s->pace_mu);
    s->response_budget = bytes;
    pthread_mutex_unlock(&s->pace_mu);
    if (!s->is_server) return;
    /* MTU downstream ASIMETRIS (server saja): MTU negosiasi ENet
     * simetris min(client,server) dikunci qname upstream client
     * (peer 80 AAAA / 105 HTTPS), padahal respons downstream
     * sanggup 495/931 B. Sertifikat TLS 4 KB jadi 57-79 fragmen
     * 47-72 B dan macet sesudah burst pertama. Penerima ENet
     * tidak menolak paket > MTU negosiasi (buffer 4096), jadi
     * peer MTU server dinaikkan sepihak: 3 paket wire per
     * respons (peer <= budget/3 - overhead), plafon 512.
     * HTTPS: peer 105->283, payload/fragmen 72->250 B.
     * AAAA: peer 80->138, payload 47->105 B.
     * Budget kecil (EDNS 512) tidak menaikkan apa pun.
     * Upstream client tidak berubah (tetap batas qname). */
    int peer = bytes / 3 - WIRE_OVERHEAD;
    if (peer > 512) peer = 512;
    if (peer < 80) return;
    int mtu = peer + WIRE_OVERHEAD;
    if (mtu > s->down_mtu) s->down_mtu = mtu;
    dnstt_enet_set_mtu(s, s->down_mtu);
}
void dnstt_enet_set_mtu(dnstt_enet_session *s, int mtu) {
    if (!s || mtu <= s->mtu) return;
    s->mtu = mtu;
    int enet_mtu = mtu - WIRE_OVERHEAD;
    if (enet_mtu < 80) enet_mtu = 80;
    pthread_mutex_lock(&s->enet_mu);
    if (s->host && (int)s->host->mtu < enet_mtu)
        s->host->mtu = (enet_uint32)enet_mtu;
    /* Promosi lahir-A: peer sudah negosiasi MTU kecil; naikkan
     * peer juga atau fragmentasi tetap 52 B/fragmen seumur sesi. */
    if (s->peer && (int)s->peer->mtu < enet_mtu)
        s->peer->mtu = (enet_uint32)enet_mtu;
    pthread_mutex_unlock(&s->enet_mu);
}

/* Klasifikasi pure-control: semua command ACK/CONNECT/VERIFY/
 * DISCONNECT/PING/BANDWIDTH/THROTTLE, tanpa SEND_* berdata.
 * ACK sering piggyback di paket data — paket itu BUKAN prio.
 * Parse gagal = bukan prio (aman). Ukuran command dari
 * third_party/enet/protocol.c commandSizes. */
static int enet_pure_control(const uint8_t *pkt, size_t len) {
    static const uint8_t cmd_size[13] = {
        0, 8, 48, 44, 8, 4, 6, 8, 24, 8, 12, 16, 24
    };
    if (len < 2) return 0;
    uint16_t peer_id = (uint16_t)((pkt[0] << 8) | pkt[1]);
    size_t off = (peer_id & 0x8000) ? 4 : 2; /* sentTime bila flag */
    int any = 0;
    while (off + 4 <= len) {
        int cmd = pkt[off] & 0x0F;
        if (cmd == 0 || cmd >= 13) return 0;
        if (cmd == 6 || cmd == 7 || cmd == 8 || cmd == 9 || cmd == 12)
            return 0; /* SEND_* berdata */
        off += cmd_size[cmd];
        any = 1;
    }
    return any && off == len;
}

/* Paket ENet plaintext dari host -> bungkus conv+tipe+PSK -> antre. */
static int vsock_send(void *user, const uint8_t *pkt, size_t len) {
    dnstt_enet_session *s = user;
    pthread_mutex_lock(&s->psk_mu);
    if (!s->psk) { pthread_mutex_unlock(&s->psk_mu); return -1; }
    size_t cap = 7 + 4 + len + 16;
    uint8_t *wire = malloc(cap);
    if (!wire) { pthread_mutex_unlock(&s->psk_mu); return -1; }
    wire[0] = (uint8_t)s->conv; wire[1] = (uint8_t)(s->conv >> 8);
    wire[2] = (uint8_t)(s->conv >> 16); wire[3] = (uint8_t)(s->conv >> 24);
    wire[4] = 'E';
    long n = dnstt_psk_pkt_encrypt(s->psk, pkt, len, wire + 7, cap - 7);
    pthread_mutex_unlock(&s->psk_mu);
    if (n > 0) { wire[5] = (uint8_t)n; wire[6] = (uint8_t)(n >> 8); }
    int rc = n > 0 ? outq_push_prio(s, wire, (size_t)(7 + n),
                                    enet_pure_control(pkt, len)) : -1;
    free(wire);
    return rc;
}
static int send_hello(dnstt_enet_session *s) {
    uint8_t wire[7 + DNSTT_PSK_HELLO_LEN];
    wire[0] = (uint8_t)s->conv; wire[1] = (uint8_t)(s->conv >> 8);
    wire[2] = (uint8_t)(s->conv >> 16); wire[3] = (uint8_t)(s->conv >> 24);
    wire[4] = 'H';
    wire[5] = DNSTT_PSK_HELLO_LEN; wire[6] = 0;
    memcpy(wire + 7, s->hello, DNSTT_PSK_HELLO_LEN);
    return s->out(wire, sizeof wire, s->user);
}

/* ----- aliran ----- */
static void stream_reset_locked(stream_slot *st) {
    st->used = 0; st->accepted = 0; st->queued = 0;
    st->fin_sent = 0; st->fin_recv = 0; st->recv_error = 0; st->rx_total = 0; st->fwd_total = 0;
    st->buf_len = 0; st->buf_off = 0;
}
static void maybe_free_slot_locked(stream_slot *st) {
    if (st->used && st->app_refs == 0 && st->fin_sent && st->fin_recv && st->buf_off >= st->buf_len)
        stream_reset_locked(st);
}
static int send_ctrl(dnstt_enet_session *s, int channel, uint32_t gen,
                     uint8_t type, const uint8_t *data, size_t len) {
    uint8_t *buf = malloc(HDR_LEN + len);
    if (!buf) return -1;
    buf[0] = type;
    buf[1] = (uint8_t)gen; buf[2] = (uint8_t)(gen >> 8);
    buf[3] = (uint8_t)(gen >> 16); buf[4] = (uint8_t)(gen >> 24);
    if (len) memcpy(buf + HDR_LEN, data, len);
    pthread_mutex_lock(&s->enet_mu);
    int rc = -1;
    if (s->peer) {
        ENetPacket *p = enet_packet_create(buf, HDR_LEN + len, ENET_PACKET_FLAG_RELIABLE);
        if (p) {
            rc = enet_peer_send(s->peer, (enet_uint8)channel, p);
            if (rc != 0) enet_packet_destroy(p);
        }
    }
    pthread_mutex_unlock(&s->enet_mu);
    free(buf);
    return rc;
}
static void handle_receive(dnstt_enet_session *s, int channel,
                           const uint8_t *data, size_t len) {
    if (channel < 0 || channel >= DNSTT_ENET_MAX_STREAMS || len < HDR_LEN) return;
    uint8_t type = data[0];
    uint32_t gen = (uint32_t)data[1] | ((uint32_t)data[2] << 8) |
                   ((uint32_t)data[3] << 16) | ((uint32_t)data[4] << 24);
    int reject_gen = 0;
    pthread_mutex_lock(&s->mu);
    stream_slot *st = &s->streams[channel];
    if (type == 'O') {
        if (st->used && st->gen != gen && st->app_refs > 0) {
            /* Slot lama masih dipegang thread aplikasi: me-resetnya
             * membuat thread lama mencuri/menutup stream baru (ABA).
             * Tolak generasi baru dengan F; pengirim gagal bersih dan
             * retry di kanal lain, stream lama tidak tercemar. */
            reject_gen = 1;
            fprintf(stderr, "embengdns-enet: O ditolak kanal %d gen %u (slot lama refs %d)\n",
                    channel, gen, st->app_refs);
        } else {
            if (st->used && st->gen != gen) stream_reset_locked(st);
            if (!st->used) {
                stream_reset_locked(st);
                st->used = 1; st->gen = gen;
                int nt = (s->accept_tail + 1) % (DNSTT_ENET_MAX_STREAMS + 1);
                if (nt != s->accept_head && !st->queued) {
                    s->accept_q[s->accept_tail] = st;
                    s->accept_tail = nt;
                    st->queued = 1;
                } else {
                    stream_reset_locked(st);
                    reject_gen = 1;
                }
            }
        }
    } else if (!(st->used && st->gen == gen)) { static int drop_n; if (++drop_n <= 20 || drop_n % 20 == 0) { fprintf(stderr, "[stream] buang kanal=%d tipe=%c gen=%u slotgen=%u used=%d len=%zu total=%d", channel, type, gen, st->gen, st->used, len, drop_n); fputc(10, stderr); } } else if (st->used && st->gen == gen) {
        if (type == 'D' && len > HDR_LEN) {
            size_t add = len - HDR_LEN;
            if (st->recv_error) {
            } else if (st->buf_len - st->buf_off + add <= RECV_BUF_MAX) {
                if (st->buf_off > 0 && st->buf_off == st->buf_len) {
                    st->buf_len = 0; st->buf_off = 0;
                }
                if (st->buf_len + add > st->buf_cap) {
                    size_t ncap = st->buf_cap ? st->buf_cap : 16384;
                    while (ncap < st->buf_len + add) ncap *= 2;
                    uint8_t *nb = realloc(st->buf, ncap);
                    if (nb) { st->buf = nb; st->buf_cap = ncap; }
                }
                if (st->buf_len + add <= st->buf_cap) {
                    memcpy(st->buf + st->buf_len, data + HDR_LEN, add); st->rx_total += add; if (st->rx_total == add || add <= 16) { fprintf(stderr, "[stream] rx kanal=%d gen=%u len=%zu total=%llu", channel, gen, add, (unsigned long long)st->rx_total); fputc(10, stderr); }
                    st->buf_len += add;
                } else {
                    st->fin_recv = 1; st->recv_error = 1;
                }
            } else {
                st->fin_recv = 1; st->recv_error = 1;
            }
        } else if (type == 'F') {
            st->fin_recv = 1;
            maybe_free_slot_locked(st);
        }
    }
    pthread_cond_broadcast(&s->cond);
    pthread_mutex_unlock(&s->mu);
    if (reject_gen) send_ctrl(s, channel, gen, 'F', NULL, 0);
}

/* ----- thread servis ----- */
static void *svc_main(void *arg) {
    dnstt_enet_session *s = arg;
    while (!s->dead) {
        ENetEvent ev;
        pthread_mutex_lock(&s->enet_mu);
        int rc = enet_host_service(s->host, &ev, 0);
        pthread_mutex_unlock(&s->enet_mu);
        if (rc > 0) {
            if (ev.type == ENET_EVENT_TYPE_CONNECT) {
                pthread_mutex_lock(&s->enet_mu);
                s->peer = ev.peer;
                enet_peer_ping_interval(ev.peer, 5000);
                /* Estimasi RTT awal jalur DNS seluler (~800 ms di
                 * by.U), bukan bawaan ENet 500 ms: RTO awal
                 * 1000+4x250=2000 ms mencegah badai retransmit
                 * duplikat sebelum sampel RTT pertama masuk. */
                if (ev.peer->roundTripTime < 1000) {
                    ev.peer->roundTripTime = 1000;
                    ev.peer->roundTripTimeVariance = 250;
                    /* ACK pertama menetapkan RTT = sampel asli
                     * (jalur handle_acknowledge lastReceiveTime==0),
                     * bukan merangkak /8 dari 1000 sambil variance
                     * meledak — itu membuat RTO raksasa dan e2e
                     * lokal retransmit ratusan kali. */
                    ev.peer->lastReceiveTime = 0;
                }
                /* Dead-peer: min 8 dtk, maks 45 dtk (panduan
                 * 5-8/30-45 dtk) — RTT by.U 0,8-1,4 dtk tidak
                 * boleh memicu putus palsu, peer mati tetap
                 * terdeteksi <1 menit. */
                enet_peer_timeout(ev.peer, 32, 8000, 45000);
                /* Throttle bawaan ENet dimatikan: pacer kita yang
                 * mengatur laju, throttle ganda bikin window ciut. */
                enet_peer_throttle_configure(ev.peer, 60000, 32, 0);
                /* MTU downstream asimetris yang ditetapkan sebelum
                 * peer ada (set_response_budget saat sesi dibuat). */
                if (s->is_server && s->down_mtu > 0) {
                    int enet_mtu = s->down_mtu - WIRE_OVERHEAD;
                    if (enet_mtu >= 80 && (int)ev.peer->mtu < enet_mtu)
                        ev.peer->mtu = (enet_uint32)enet_mtu;
                    if (enet_mtu >= 80 && (int)s->host->mtu < enet_mtu)
                        s->host->mtu = (enet_uint32)enet_mtu;
                }
                pthread_mutex_unlock(&s->enet_mu);
                pthread_mutex_lock(&s->mu);
                s->connected = 1;
                pthread_cond_broadcast(&s->cond);
                pthread_mutex_unlock(&s->mu);
            } else if (ev.type == ENET_EVENT_TYPE_RECEIVE) {
                handle_receive(s, ev.channelID, ev.packet->data, ev.packet->dataLength);
                enet_packet_destroy(ev.packet); outq_flush(s);
            } else if (ev.type == ENET_EVENT_TYPE_DISCONNECT) {
                pthread_mutex_lock(&s->mu);
                s->connected = 0;
                /* FIN-kan semua stream: pembaca lama menggantung
                 * selamanya, penulis gagal tanpa F terkirim. */
                for (int i = 0; i < DNSTT_ENET_MAX_STREAMS; i++)
                    if (s->streams[i].used) s->streams[i].fin_recv = 1;
                pthread_cond_broadcast(&s->cond);
                pthread_mutex_unlock(&s->mu);
            }
            continue; /* kuras event berikutnya segera */
        }
        outq_flush(s);
        /* Adaptasi pacer dari RTT/loss ENet (selain laporan hasil
         * query DNS dari sesi client): tiap 500 ms. */
        {
            static _Thread_local uint32_t last_adj;
            uint32_t now = dnstt_now_ms();
            if (now - last_adj >= 500) {
                last_adj = now;
                pthread_mutex_lock(&s->enet_mu);
                int rtt = -1;
                uint32_t sent = 0, lost = 0;
                if (s->peer && s->connected) {
                    rtt = (int)s->peer->roundTripTime;
                    sent = s->peer->packetsSent;
                    lost = s->peer->packetsLost;
                }
                pthread_mutex_unlock(&s->enet_mu);
                if (rtt >= 0) {
                    if (s->is_server) {
                        /* Server tidak menerima hasil per query
                         * DNS. Dulu hanya satu sampel RTT/500 ms
                         * diumpan, padahal pacer butuh >=8 hasil
                         * dalam 2,5 dtk — AIMD server tidak
                         * pernah menyesuaikan. Sekarang delta
                         * packetsSent/packetsLost ENet diumpan
                         * sebagai hasil per paket (diskala maks
                         * 64 laporan/500 ms, rasio loss dijaga).
                         * ENet me-reset kedua counter tiap epoch
                         * loss; nilai yang mundur diperlakukan
                         * sebagai delta epoch baru. */
                        uint32_t dsent = sent >= s->pace_last_sent
                            ? sent - s->pace_last_sent : sent;
                        uint32_t dlost = lost >= s->pace_last_lost
                            ? lost - s->pace_last_lost : lost;
                        s->pace_last_sent = sent;
                        s->pace_last_lost = lost;
                        uint32_t ok = dsent > dlost ? dsent - dlost : 0;
                        uint32_t total = ok + dlost;
                        if (total > 64) {
                            uint32_t feed_lost = (uint32_t)(((uint64_t)dlost * 64 + total / 2) / total);
                            if (dlost > 0 && feed_lost == 0) feed_lost = 1;
                            if (feed_lost > 64) feed_lost = 64;
                            dlost = feed_lost;
                            ok = 64 - feed_lost;
                        }
                        for (uint32_t i = 0; i < ok; i++)
                            dnstt_enet_pace_result(s, rtt);
                        for (uint32_t i = 0; i < dlost; i++)
                            dnstt_enet_pace_result(s, -1);
                    } else {
                        dnstt_enet_pace_result(s, rtt);
                        /* Loss client diumpan per query
                         * kedaluwarsa dari poll_main sesi, bukan
                         * packetLoss ENet yang encer. */
                    }
                    double qps;
                    int resp_budget;
                    pthread_mutex_lock(&s->pace_mu);
                    qps = s->pacer.qps;
                    resp_budget = s->response_budget;
                    pthread_mutex_unlock(&s->pace_mu);
                    if (!s->is_server) {
                        int users = pacer_shared_users(&g_client_pacer);
                        qps = pacer_shared_qps(&g_client_pacer) /
                              (users > 0 ? users : 1);
                    }
                    /* Window = BDP: QPS per tunnel x byte payload
                     * per respons x RTT. Dulu win dibatasi 16 KB
                     * DAN bandwidth diset win*16 padahal ENet
                     * menghitung window = bandwidth/64, jadi
                     * window efektif maks cuma 4 KB per tunnel
                     * (~0,33 Mbps pada RTT 100 ms) — plafon engine
                     * jauh sebelum operator/resolver. Sekarang
                     * faktor 64 yang benar dan cap 256 KB. */
                    double bytes_per_query = resp_budget > 0
                        ? resp_budget
                        : (s->mtu - WIRE_OVERHEAD) * 4.0;
                    double rtt_s = (rtt > 250 ? rtt : 250) / 1000.0;
                    double win = qps * bytes_per_query * rtt_s;
                    if (win < 4096) win = 4096;
                    /* Cap asimetris (koreksi Daniel): downstream
                     * server 96 KB, upstream client 24 KB. Cap
                     * 4-8 KB mencekik di RTT 0,8-1,4 dtk
                     * (~5,7 KB/dtk); 256 KB lama menumpuk
                     * retransmit. Bandwidth limit ini yang
                     * mengikat windowSize ENet (window =
                     * bandwidth/64, dihitung ulang tiap ACK/
                     * bandwidth-limit), jadi growth dinamis
                     * ikut terikat cap ini. */
                    /* Server: qps di atas dari pacer server 240
                     * (bukan laju query client nyata) membuat win
                     * selalu mentok cap — window 48 KB = 5-10 dtk
                     * antrean di drain DNS nyata, paket basi >3 dtk
                     * dibuang lalu retransmit (unacked 531/retrans
                     * 444). Cap server lebih ketat sampai drain
                     * nyata diukur: 24 KB. */
                    double win_down = win > (s->is_server ? 24576 : 49152)
                        ? (s->is_server ? 24576 : 49152) : win;
                    double win_up = win > 24576 ? 24576 : win;
                    /* Cap window relatif MTU: 512 paket in-flight.
                     * Cap lama 64 paket = window ~5 KB di mode
                     * AAAA (host MTU 80): pada RTT DNS 1,6 dtk
                     * plafon downstream cuma ~3 KB/dtk per tunnel
                     * — konek cepat tapi internet tidak jalan,
                     * unacked/retrans menumpuk (lapangan
                     * 2026-12-16). BDP nyata: QPS x budget respons
                     * x RTT di atas; win_max asimetris tetap
                     * mengikat (server 96 KB / client 24 KB). */
                    /* Server 64 paket (drain nyata ~5 fragmen/respons;
                     * 128 = antrean >3 dtk kena stale-drop siklus
                     * retransmit; di bawah outq 256/CID 384:
                     * dump window tidak lagi tail-drop di antrean
                     * sendiri); client tetap 512 (qps-nya nyata). */
                    double win_cap = (double)s->host->mtu *
                        (s->is_server ? 64.0 : 512.0);
                    if (win_cap < 4096) win_cap = 4096;
                    if (win_down > win_cap) win_down = win_cap;
                    if (win_up > win_cap) win_up = win_cap;
                    /* Asimetris sungguhan: ENet window kirim =
                     * min(outgoing lokal, incoming lawan)/64.
                     * Dulu incoming=outgoing=win sehingga cap
                     * client 24KB mengikat downstream server
                     * (cross-cap). Client incoming=down,
                     * server outgoing=down. */
                    double bw_in = s->is_server ? win_up : win_down;
                    double bw_out = s->is_server ? win_down : win_up;
                    pthread_mutex_lock(&s->enet_mu);
                    enet_host_bandwidth_limit(s->host,
                        (enet_uint32)(bw_in * 64), (enet_uint32)(bw_out * 64));
                    pthread_mutex_unlock(&s->enet_mu);
                }
            }
        }
        /* Tidur sampai ada antrean/input masuk atau 3 ms (timer
         * ENet). Dulu bangun tiap 3 ms + broadcast ke semua
         * penulis tiap putaran: boros CPU/baterai dan kontensi.
         * Penulis yang menunggu in-transit tetap bangun berkala
         * lewat timeout baca/tulis mereka sendiri + broadcast
         * saat event connect/receive/disconnect. */
        pthread_mutex_lock(&s->mu);
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_nsec += 3 * 1000 * 1000;
        if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
        pthread_cond_timedwait(&s->svc_cond, &s->mu, &ts);
        pthread_mutex_unlock(&s->mu);
    }
    return NULL;
}

dnstt_enet_session *dnstt_enet_new(uint32_t conv, int mtu, int is_server,
                                   dnstt_enet_output_fn out, void *user) {
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    /* enet_initialize kita no-op, tapi panggil sekali untuk rapi. */
    pthread_once(&once, (void (*)(void))enet_initialize);
    dnstt_enet_session *s = calloc(1, sizeof *s);
    if (!s) return NULL;
    s->conv = conv; s->mtu = mtu; s->is_server = is_server;
    s->out = out; s->user = user;
    pthread_mutex_init(&s->mu, NULL);
    pthread_cond_init(&s->cond, NULL);
    pthread_mutex_init(&s->enet_mu, NULL);
    pthread_mutex_init(&s->pace_mu, NULL);
    pthread_mutex_init(&s->psk_mu, NULL);
    pthread_cond_init(&s->svc_cond, NULL);
    pthread_mutex_init(&s->flush_mu, NULL);
    pthread_mutex_init(&s->write_mu, NULL);
    for (int i = 0; i < DNSTT_ENET_MAX_STREAMS; i++) {
        s->streams[i].sess = s;
        s->streams[i].channel = i;
    }
    if (is_server)
        pacer_init(&s->pacer, 240, 40, 1920, 64, dnstt_now_ms());
    else
        /* Awal agregat 20 QPS + burst 6 untuk SEMUA tunnel
         * (pacer bersama). Awal 40 diuji 2026-12-16 dan
         * MEMBUNUH handshake tunnel 2 di test_carrier_e2e
         * (penalty box operator) — jangan naikkan. Lemotnya
         * bukan QPS awal, tapi potongan bloat pacer yang
         * membatalkan ramp tiap 500 ms (lihat pacer.c).
         * Micro-burst t=0 dicegah token awal 1 di pacer_init. */
        pacer_shared_init(&g_client_pacer, 20, 20,
                          client_pace_ceiling(), 6, dnstt_now_ms());
    ENetAddress addr;
    addr.host = EMBENG_VSOCK_PEER_HOST;
    addr.port = EMBENG_VSOCK_PEER_PORT;
    s->host = enet_host_create(is_server ? &addr : NULL, 1,
                               DNSTT_ENET_MAX_STREAMS, 0, 0);
    if (!s->host) { free(s); return NULL; }
    int enet_mtu = mtu - WIRE_OVERHEAD;
    if (enet_mtu < 80) enet_mtu = 80;
    s->host->mtu = (enet_uint32)enet_mtu;
    /* Window ENet awal 16 KB: bandwidth = window x 64 (rumus
     * ENet window = bandwidth/64). Dulu 32768 -> window 1 KB.
     * Window dinamis di svc_main menyesuaikan BDP + cap MTU. */
    enet_host_bandwidth_limit(s->host, 16384 * 64, 16384 * 64);
    embeng_vsock_attach(s->host->socket, vsock_send, s);
    if (pthread_create(&s->svc_thread, NULL, svc_main, s) != 0) {
        enet_host_destroy(s->host);
        free(s);
        return NULL;
    }
    s->svc_started = 1;
    return s;
}

/* Buang antrean keluar berkunci lama saat re-key: ciphertext lama
 * tidak akan pernah diterima sesi lawan yang baru. */
static void purge_outq(dnstt_enet_session *s) {
    pthread_mutex_lock(&s->pace_mu);
    out_node *n = s->out_head;
    s->out_head = s->out_tail = NULL;
    s->out_count = 0;
    pthread_mutex_unlock(&s->pace_mu);
    while (n) { out_node *nx = n->next; free(n->data); free(n); n = nx; }
}
/* Reset aliran/antrean accept sebelum terhubung saat re-key:
 * stream dari sesi lama tidak boleh bocor ke sesi baru. */
static void reset_streams_preconnect(dnstt_enet_session *s) {
    pthread_mutex_lock(&s->mu);
    if (!s->connected) {
        for (int i = 0; i < DNSTT_ENET_MAX_STREAMS; i++)
            if (s->streams[i].app_refs == 0)
                stream_reset_locked(&s->streams[i]);
            else
                s->streams[i].fin_recv = 1;
        s->accept_head = s->accept_tail = 0;
    }
    pthread_cond_broadcast(&s->cond);
    pthread_mutex_unlock(&s->mu);
}
/* Hash salt untuk log diagnostik (salt plaintext di hello; hash cukup mencocokkan client vs server). */ static uint32_t salt_hash16(const uint8_t *p) { uint32_t h = 2166136261u; for (int i = 0; i < 16; i++) { h ^= p[i]; h *= 16777619u; } return h; } static int enet_input_one(dnstt_enet_session *s, const uint8_t *pkt, size_t len) {
    if (len < 7) return -1;
    uint32_t conv = (uint32_t)pkt[0] | ((uint32_t)pkt[1] << 8) |
                    ((uint32_t)pkt[2] << 16) | ((uint32_t)pkt[3] << 24);
    if (conv != s->conv) return -2;
    size_t blen = (size_t)pkt[5] | ((size_t)pkt[6] << 8);
    if (7 + blen > len) return -1;
    const uint8_t *body = pkt + 7;
    if (pkt[4] == 'H') {
        pthread_mutex_lock(&s->mu);
        int st = s->hs_state;
        pthread_mutex_unlock(&s->mu);
        if (s->is_server) {
            if (st == 2) {
                /* Hello dengan salt_c beda sebelum terhubung =
                 * client memulai ulang: proses ulang supaya kunci
                 * tidak basi. Salt sama: balas reply yang sama. */
                pthread_mutex_lock(&s->mu);
                int conn = s->connected;
                int same = s->srv_hello_ready &&
                    memcmp(s->srv_hello, body, DNSTT_PSK_HELLO_LEN) == 0;
                if (!same && blen == DNSTT_PSK_HELLO_LEN) { if (conn) { pthread_mutex_unlock(&s->mu); return 0; } /*
                    if (!s->connected || memcmp(body, s->last_salt_s, DNSTT_PSK_HELLO_LEN) == 0) memcpy(s->srv_hello, body, DNSTT_PSK_HELLO_LEN); /* salt sesi aktif tidak dirotasi hello basi */
                    s->srv_hello_ready = 1;
                    s->hs_state = 1;
                    pthread_cond_broadcast(&s->cond);
                    pthread_mutex_unlock(&s->mu);
                    /* Kunci lama dimatikan sekarang (di bawah
                     * psk_mu, sama dengan vsock_send/input) dan
                     * antrean/aliran lama dibersihkan, supaya
                     * tidak ada ciphertext basi yang terkirim ke
                     * sesi client yang baru. */
                    pthread_mutex_lock(&s->psk_mu);
                    if (s->psk) dnstt_psk_pkt_free(s->psk);
                    s->psk = NULL;
                    pthread_mutex_unlock(&s->psk_mu);
                    purge_outq(s);
                    reset_streams_preconnect(s);
                    return 0;
                }
                pthread_mutex_unlock(&s->mu);
                send_hello(s); return 0;
            }
            if (blen == DNSTT_PSK_HELLO_LEN) {
                pthread_mutex_lock(&s->mu);
                if (!s->connected || memcmp(body, s->last_salt_s, DNSTT_PSK_HELLO_LEN) == 0) memcpy(s->srv_hello, body, DNSTT_PSK_HELLO_LEN); /* salt sesi aktif tidak dirotasi hello basi */
                s->srv_hello_ready = 1;
                pthread_cond_broadcast(&s->cond);
                pthread_mutex_unlock(&s->mu);
                return 0;
            }
            return -1;
        }
        if (st == 1 || st == 2) {
            /* st==2 tapi belum terhubung: reply bisa dari sesi
             * server yang dibuat ulang (salt_s beda) — finish
             * menurunkan ulang kunci; duplikat salt sama diabaikan
             * di dalam finish. Pointer psk + finish di bawah
             * psk_mu supaya vsock_send/input tidak membaca state
             * yang sedang diganti. */
            pthread_mutex_lock(&s->mu);
            int conn = s->connected;
            pthread_mutex_unlock(&s->mu);
            if (st == 2 && s->last_salt_s_valid && blen >= 16 && memcmp(s->last_salt_s, body, 16) == 0) return 0;
            pthread_mutex_lock(&s->psk_mu);
            /* Salt pertama menang sesudah connected: greeting/CONNECT membuktikan kunci aktif benar, reply salt beda pasti basi. Rekey di sini dulu membunuh sesi dan data turun jadi kode=-3. */ if (conn && st == 2 && s->last_salt_s_valid && blen >= 16 && memcmp(s->last_salt_s, body, 16) != 0) { fprintf(stderr, "[salt] client abaikan rekey conv=%08x salt_c=%08x salt_s_lama=%08x salt_s_baru=%08x", s->conv, salt_hash16(s->hello), salt_hash16(s->last_salt_s), salt_hash16(body)); fputc(10, stderr); pthread_mutex_unlock(&s->psk_mu); return 0; } int have_psk = s->psk != NULL;
            int fin = have_psk
                ? dnstt_psk_pkt_client_finish(s->psk, body, blen) : -1; fprintf(stderr, "[salt] client finish fin=%d conn=%d conv=%08x salt_c=%08x salt_s=%08x", fin, conn, s->conv, salt_hash16(s->hello), salt_hash16(body)); fputc(10, stderr);
            pthread_mutex_unlock(&s->psk_mu);
            if (fin == 0) {
                int salt_changed = !s->last_salt_s_valid ||
                    memcmp(s->last_salt_s, body, 16) != 0;
                memcpy(s->last_salt_s, body, 16);
                s->last_salt_s_valid = 1;
                if (st == 2 && salt_changed) { fprintf(stderr, "[rekey] salt server berubah conn=%d", conn); fputc(10, stderr); if (conn) { pthread_mutex_lock(&s->mu); s->connected = 0; for (int i = 0; i < DNSTT_ENET_MAX_STREAMS; i++) if (s->streams[i].used) s->streams[i].fin_recv = 1; pthread_cond_broadcast(&s->cond); pthread_mutex_unlock(&s->mu); s->dead = 1; }
                    purge_outq(s);
                    reset_streams_preconnect(s);
                }
                pthread_mutex_lock(&s->mu);
                s->hs_state = 2;
                pthread_cond_broadcast(&s->cond);
                pthread_mutex_unlock(&s->mu);
                return 0;
            }
            return -1;
        }
        return -1;
    }
    if (pkt[4] != 'E') return -1;
    uint8_t plain[4096];
    pthread_mutex_lock(&s->psk_mu);
    long n = s->psk
        ? dnstt_psk_pkt_decrypt(s->psk, body, blen, plain, sizeof plain)
        : -1;
    pthread_mutex_unlock(&s->psk_mu);
    if (n == -2) return -4; if (n == -3) return -5; if (n <= 0) return -3;
    if (s->is_server) { static int naik_rx; if (++naik_rx <= 20 || naik_rx % 20 == 0) { fprintf(stderr, "[naik] server terima len=%d total=%d", n, naik_rx); fputc(10, stderr); } } return embeng_vsock_inject(s->host->socket, plain, (size_t)n);
}
int dnstt_enet_input(dnstt_enet_session *s, const uint8_t *pkt, size_t len) {
    if (!s || len < 7) return -1;
    /* Satu respons NS mentah bisa berisi beberapa paket wire
     * berurutan: proses semuanya. */
    int any = -1;
    size_t off = 0;
    while (off + 7 <= len) {
        size_t blen = (size_t)pkt[off + 5] | ((size_t)pkt[off + 6] << 8);
        if (off + 7 + blen > len) break;
        int rc = enet_input_one(s, pkt + off, 7 + blen); if (rc == 0) any = 0; else if (any != 0) any = rc;
        off += 7 + blen;
    }
    pthread_mutex_lock(&s->mu);
    pthread_cond_signal(&s->svc_cond);
    pthread_mutex_unlock(&s->mu);
    return any;
}

int dnstt_enet_handshake(dnstt_enet_session *s, const uint8_t psk[32],
                         uint32_t deadline_ms, uint8_t dgram_key_out[32]) {
    return dnstt_enet_handshake_cb(s, psk, deadline_ms, dgram_key_out, NULL, NULL);
}
int dnstt_enet_handshake_cb(dnstt_enet_session *s, const uint8_t psk[32],
                            uint32_t deadline_ms, uint8_t dgram_key_out[32],
                            dnstt_enet_key_cb on_key, void *cb_ctx) {
    int key_notified = 0;
    if (!s) return -1;
    if (!s->is_server) {
        {
            dnstt_psk_pkt *pkt = NULL;
            if (dnstt_psk_pkt_client_hello(psk, s->hello, &pkt) != 0) return -1;
            pthread_mutex_lock(&s->psk_mu);
            if (s->psk) dnstt_psk_pkt_free(s->psk);
            s->psk = pkt;
            pthread_mutex_unlock(&s->psk_mu);
        }
        pthread_mutex_lock(&s->mu);
        s->hs_state = 1;
        pthread_mutex_unlock(&s->mu);
        uint32_t last_send = 0;
        for (;;) {
            pthread_mutex_lock(&s->mu);
            int done = s->hs_state == 2;
            pthread_mutex_unlock(&s->mu);
            if (done) break;
            uint32_t now = dnstt_now_ms();
            if (deadline_ms && (int32_t)(now - deadline_ms) >= 0) return -1;
            if (s->dead) return -2;
            if (now - last_send >= 1000 || last_send == 0) {
                send_hello(s);
                last_send = now;
            }
            struct timespec ts = { 0, 20 * 1000 * 1000 };
            nanosleep(&ts, NULL);
        }
        /* Koneksi ENet. */
        ENetAddress addr;
        addr.host = EMBENG_VSOCK_PEER_HOST;
        addr.port = EMBENG_VSOCK_PEER_PORT;
        pthread_mutex_lock(&s->enet_mu);
        s->peer = enet_host_connect(s->host, &addr, DNSTT_ENET_MAX_STREAMS, 0);
        pthread_mutex_unlock(&s->enet_mu);
        if (!s->peer) return -1;
    }
    /* Tunggu peer terhubung (client: sesudah connect; server:
     * handshake PSK diproses saat hello tiba — lihat catatan di
     * dnstt_enet_server_hello_input).
     * Hello/reply DIULANG tiap 1 detik sampai terhubung, bukan
     * berhenti sesudah PSK lolos: bila sesi lawan mati/dibuat
     * ulang di tengah connect (deadline server 15 dtk dulu vs
     * client 60 dtk), sesi baru menunggu hello yang tidak akan
     * pernah datang lagi dan semua paket 'E' ditolak — gagal
     * beruntun selamanya (log lapangan 2026-12-15: satu sesi
     * hidup, sesi lain handshake/enet gagal tiap 15 dtk). */
    uint32_t last_hello_send = 0;
    for (;;) {
        if (s->is_server && s->hs_state != 2) {
            pthread_mutex_lock(&s->mu);
            int ready = s->srv_hello_ready;
            uint8_t hello[DNSTT_PSK_HELLO_LEN];
            if (ready) memcpy(hello, s->srv_hello, sizeof hello);
            pthread_mutex_unlock(&s->mu);
            if (ready) {
                uint8_t reply[DNSTT_PSK_HELLO_LEN];
                dnstt_psk_pkt *pkt = NULL;
                if (dnstt_psk_pkt_server_hello(psk, hello, sizeof hello,
                                               reply, &pkt) != 0)
                    return -1; /* PSK salah: diam, sesi mati */
                pthread_mutex_lock(&s->psk_mu);
                if (s->psk) dnstt_psk_pkt_free(s->psk);
                s->psk = pkt;
                pthread_mutex_unlock(&s->psk_mu);
                key_notified = 0; /* kunci datagram ikut berubah */
                memcpy(s->hello, reply, sizeof reply);            fprintf(stderr, "[salt] server hello conv=%08x salt_c=%08x salt_s=%08x", s->conv, salt_hash16(hello), salt_hash16(reply)); fputc(10, stderr);
                pthread_mutex_lock(&s->mu);
                s->hs_state = 2;
                pthread_cond_broadcast(&s->cond);
                pthread_mutex_unlock(&s->mu);
                send_hello(s);
            }
        }
        if (on_key && !key_notified) {
            pthread_mutex_lock(&s->mu);
            int hs2 = s->hs_state;
            pthread_mutex_unlock(&s->mu);
            if (hs2 == 2) {
                uint8_t dk[32];
                pthread_mutex_lock(&s->psk_mu);
                int kok = s->psk &&
                    dnstt_psk_pkt_dgram_key(s->psk, dk) == 0;
                pthread_mutex_unlock(&s->psk_mu);
                if (kok) on_key(dk, cb_ctx);
                memset(dk, 0, sizeof dk);
                key_notified = 1;
            }
        }
        pthread_mutex_lock(&s->mu);
        int conn = s->connected;
        int hs = s->hs_state;
        pthread_mutex_unlock(&s->mu);
        if (conn && hs == 2) break;
        if (hs == 2 && dnstt_now_ms() - last_hello_send >= 10000) { /* hello sekali; ulang hanya pemulihan sesi lawan mati */
            send_hello(s);
            last_hello_send = dnstt_now_ms();
        }
        uint32_t now = dnstt_now_ms();
        if (deadline_ms && (int32_t)(now - deadline_ms) >= 0) return -1;
        if (s->dead) return -2;
        struct timespec ts = { 0, 20 * 1000 * 1000 };
        nanosleep(&ts, NULL);
    }
    if (dgram_key_out) {
        pthread_mutex_lock(&s->psk_mu);
        int rc = s->psk
            ? dnstt_psk_pkt_dgram_key(s->psk, dgram_key_out) : -1;
        pthread_mutex_unlock(&s->psk_mu);
        return rc;
    }
    return 0;
}

static dnstt_enet_stream *handle_new(stream_slot *slot) {
    dnstt_enet_stream *h = malloc(sizeof *h);
    if (!h) return NULL;
    h->slot = slot; h->gen = slot->gen;
    atomic_init(&h->refs, 1);
    slot->app_refs++;
    return h;
}
dnstt_enet_stream *dnstt_enet_stream_retain(dnstt_enet_stream *h) {
    if (h) atomic_fetch_add(&h->refs, 1);
    return h;
}
void dnstt_enet_stream_release(dnstt_enet_stream *h) {
    if (!h) return;
    if (atomic_fetch_sub(&h->refs, 1) != 1) return;
    stream_slot *slot = h->slot;
    dnstt_enet_session *s = slot->sess;
    pthread_mutex_lock(&s->mu);
    if (slot->app_refs > 0) slot->app_refs--;
    maybe_free_slot_locked(slot);
    pthread_cond_broadcast(&s->cond);
    pthread_mutex_unlock(&s->mu);
    free(h);
}
dnstt_enet_stream *dnstt_enet_open_stream(dnstt_enet_session *s) {
    if (!s) return NULL;
    pthread_mutex_lock(&s->mu);
    stream_slot *slot = NULL;
    /* Round-robin, BUKAN slot bebas terendah: koneksi baru yang
     * langsung memakai ulang kanal koneksi sebelumnya (yang di
     * server masih dipegang thread aplikasi) ditolak F oleh
     * penjaga ABA PR31 dan tidak ada yang retry — pola lapangan
     * HTTPS timeout lalu HTTP langsung REP 5. Kursor membuat
     * kanal lama punya waktu bebas sebelum dipakai lagi. */
    for (int k = 0; k < DNSTT_ENET_MAX_STREAMS; k++) {
        int i = (s->next_channel + k) % DNSTT_ENET_MAX_STREAMS;
        if (!s->streams[i].used && s->streams[i].app_refs == 0) {
            slot = &s->streams[i];
            s->next_channel = (i + 1) % DNSTT_ENET_MAX_STREAMS;
            break;
        }
    }
    if (!slot || s->dead) { pthread_mutex_unlock(&s->mu); return NULL; }
    stream_reset_locked(slot);
    slot->used = 1; slot->accepted = 1;
    slot->gen = ++s->next_gen;
    int channel = slot->channel;
    uint32_t gen = slot->gen;
    dnstt_enet_stream *h = handle_new(slot);
    pthread_mutex_unlock(&s->mu);
    if (!h) return NULL;
    if (send_ctrl(s, channel, gen, 'O', NULL, 0) != 0) {
        pthread_mutex_lock(&s->mu);
        if (slot->gen == gen) { slot->fin_sent = 1; slot->fin_recv = 1; }
        pthread_mutex_unlock(&s->mu);
        dnstt_enet_stream_release(h);
        return NULL;
    }
    return h;
}
dnstt_enet_stream *dnstt_enet_accept_stream(dnstt_enet_session *s) {
    if (!s) return NULL;
    pthread_mutex_lock(&s->mu);
    while (s->accept_head == s->accept_tail && !s->dead)
        pthread_cond_wait(&s->cond, &s->mu);
    dnstt_enet_stream *h = NULL;
    if (s->accept_head != s->accept_tail) {
        stream_slot *slot = s->accept_q[s->accept_head];
        s->accept_head = (s->accept_head + 1) % (DNSTT_ENET_MAX_STREAMS + 1);
        slot->queued = 0;
        slot->accepted = 1;
        h = handle_new(slot);
    }
    pthread_mutex_unlock(&s->mu);
    return h;
}
static uint32_t queued_reliable_bytes_locked(dnstt_enet_session *s) {
    /* Jumlah fragmentLength ASLI, bukan jumlah command x peer MTU:
     * fragmen ekor kecil (mis. 5 B) dulu dihitung 283/512 B,
     * overcount 59-66% per chunk HTTPS sehingga brake lantai
     * 6 KB menahan sesudah ~4 chunk (lapangan PR32: CONNECT ok,
     * downstream nyaris tidak bergerak, unacked terbaca 0 karena
     * statistik lama tidak menghitung antrean ini sama sekali). */
    uint32_t v = 0;
    if (!s->peer) return 0;
    for (ENetListNode *n = enet_list_begin(&s->peer->outgoingSendReliableCommands);
         n != enet_list_end(&s->peer->outgoingSendReliableCommands);
         n = enet_list_next(n))
        v += ((ENetOutgoingCommand *)n)->fragmentLength;
    return v;
}
static uint32_t in_transit(dnstt_enet_session *s) {
    pthread_mutex_lock(&s->enet_mu);
    uint32_t v = 0;
    if (s->peer)
        v = s->peer->reliableDataInTransit + queued_reliable_bytes_locked(s);
    pthread_mutex_unlock(&s->enet_mu);
    return v;
}
static uint32_t intransit_limit(dnstt_enet_session *s) {
    pthread_mutex_lock(&s->enet_mu);
    /* Window EFEKTIF ENet = packetThrottle/SCALE x windowSize
     * (protocol.c:1474), bukan windowSize mentah: brake yang
     * memakai angka mentah mengizinkan antrean jauh di atas
     * window kirim nyata saat throttle turun. */
    uint32_t w = s->peer
        ? (uint32_t)(((uint64_t)s->peer->packetThrottle *
                      s->peer->windowSize) / ENET_PEER_PACKET_THROTTLE_SCALE)
        : 0;
    pthread_mutex_unlock(&s->enet_mu);
    uint32_t lim = w * 2;
    /* Lantai 6 KB (dulu 16 KB): window efektif mode by.U hanya
     * 1-5 KB, lantai 16 KB membiarkan ~200 fragmen antre di
     * depan stream baru = 8-10 dtk di pacer lantai 20 QPS
     * sebelum ClientHello-nya bergerak. 6 KB tetap > window
     * mode kecil + satu chunk, jadi penulis tunggal tidak
     * kelaparan, tapi antrean HOL jauh lebih pendek. */
    if (lim < 6144) lim = 6144;
    if (lim > 98304) lim = 98304;
    return lim;
}
static int handle_bad_locked(dnstt_enet_stream *h) {
    stream_slot *slot = h->slot;
    return !slot->used || slot->gen != h->gen || slot->fin_sent;
}
/* Chunk adaptif kapasitas: ~2 fragmen per chunk reliable.
 * Chunk tetap 192 B di peer MTU downstream besar (283 mode
 * HTTPS sesudah MTU asimetris) membuang kapasitas; chunk 1000 B
 * di peer MTU 80 = 19 fragmen HOL (saran yang salah arah).
 * Yang menentukan fragmen adalah peer MTU, bukan chunk. */
static size_t write_chunk(dnstt_enet_session *s) {
    pthread_mutex_lock(&s->enet_mu);
    int mtu = s->peer ? (int)s->peer->mtu : 105;
    pthread_mutex_unlock(&s->enet_mu);
    int payload = mtu - 28; /* header ENet + SendFragment */
    if (payload < 52) payload = 52;
    /* Kurangi HDR_LEN: send_ctrl menambah header stream 5 B, jadi
     * chunk 2*payload menghasilkan packet 2*payload+5 = TIGA
     * fragmen (penuh, penuh, 5 B). Fragmen 5 B membakar satu
     * reliable sequence + ACK per chunk dan tidak bisa digabung
     * ke packet berikut. Chunk yang benar = tepat 2 fragmen. */
    size_t chunk = (size_t)payload * 2 - HDR_LEN;
    if (chunk > 24) chunk = 24;
    if (chunk > 1024) chunk = 1024;
    return chunk;
}
int dnstt_enet_write(dnstt_enet_stream *h, const uint8_t *buf, size_t len) {
    if (!h) return -1;
    dnstt_enet_session *s = h->slot->sess;
    size_t off = 0;
    while (off < len) {
        if (s->dead) return -2;
        if (len > 128 && in_transit(s) > intransit_limit(s)) { fprintf(stderr, "[naik] brake len=%zu in_transit=%u limit=%u", len, in_transit(s), intransit_limit(s)); fputc(10, stderr); } for (int brake_ms = 0; len > 512 && brake_ms < 2000 && in_transit(s) > intransit_limit(s) && !s->dead; brake_ms += 5) {
            pthread_mutex_lock(&s->mu);
            /* fin_recv BUKAN alasan berhenti menulis: FIN lawan
             * hanya berarti lawan berhenti mengirim, arah kita
             * masih sah (half-close). Dulu brake yang sedang
             * aktif memotong payload di tengah record TLS. */
            int bad = handle_bad_locked(h);
            pthread_mutex_unlock(&s->mu);
            if (bad) return -1;
            struct timespec ts = { 0, 5 * 1000 * 1000 };
            nanosleep(&ts, NULL);
        }
        size_t wc = write_chunk(s);
        size_t chunk = len - off > wc ? wc : len - off;
        pthread_mutex_lock(&s->mu);
        int channel = h->slot->channel;
        int bad = handle_bad_locked(h);
        pthread_mutex_unlock(&s->mu);
        if (bad) return -1;
        /* Admisi atomik: cek brake + antre chunk di bawah write_mu.
         * Tanpa ini 21 writer bersamaan (lapangan PR32) semua
         * melihat in_transit <= limit pada saat yang sama lalu
         * semua mengantre chunk — overshoot belasan chunk di atas
         * limit, antrean reliable membengkak, tidak ada satu
         * flight TLS yang selesai duluan. Mutex hanya dipegang
         * selama satu chunk diantrekan, bukan selama brake tidur. */
        pthread_mutex_lock(&s->write_mu);
        if (len > 512 && in_transit(s) > intransit_limit(s)) {      pthread_mutex_unlock(&s->write_mu);
            struct timespec ts = { 0, 5 * 1000 * 1000 };
            nanosleep(&ts, NULL);
            continue;
        }
        int rc = send_ctrl(s, channel, h->gen, 'D', buf + off, chunk);
        pthread_mutex_unlock(&s->write_mu);
        if (rc != 0) return -4;
        off += chunk; if (off < len) { struct timespec yts = { 0, 1000 * 1000 }; nanosleep(&yts, NULL); }
    }
    return 0;
}
int dnstt_enet_write_try_all(dnstt_enet_stream *h, const uint8_t *buf, size_t len) {
    if (!h) return -1;
    dnstt_enet_session *s = h->slot->sess;
    if (s->dead || in_transit(s) > intransit_limit(s) * 2) return -1;
    size_t off = 0;
    while (off < len) {
        size_t wc = write_chunk(s);
        size_t chunk = len - off > wc ? wc : len - off;
        pthread_mutex_lock(&s->mu);
        int channel = h->slot->channel;
        int bad = handle_bad_locked(h);
        pthread_mutex_unlock(&s->mu);
        if (bad) return -1;
        if (send_ctrl(s, channel, h->gen, 'D', buf + off, chunk) != 0) return -1;
        off += chunk;
    }
    return 0;
}
static long read_common(dnstt_enet_stream *h, uint8_t *buf, size_t cap,
                        int exact, int timeout_ms) {
    if (!h) return -1;
    if (cap == 0) return 0;
    stream_slot *slot = h->slot;
    dnstt_enet_session *s = slot->sess;
    size_t got = 0;
    uint32_t deadline = timeout_ms >= 0 ? dnstt_now_ms() + (uint32_t)timeout_ms : 0;
    pthread_mutex_lock(&s->mu);
    for (;;) {
        if (slot->gen != h->gen || !slot->used) break;
        size_t avail = slot->buf_len - slot->buf_off;
        if (avail > 0) {
            size_t take = avail < cap - got ? avail : cap - got;
            memcpy(buf + got, slot->buf + slot->buf_off, take);
            slot->buf_off += take;
            got += take;
            if (slot->buf_off == slot->buf_len) { slot->buf_len = 0; slot->buf_off = 0; }
            maybe_free_slot_locked(slot);
            if (!exact || got == cap) break;
            continue;
        }
        if (slot->fin_recv || s->dead) break;
        if (timeout_ms >= 0) {
            uint32_t now = dnstt_now_ms();
            if ((int32_t)(now - deadline) >= 0) break;
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            uint32_t wait = deadline - now;
            ts.tv_sec += wait / 1000;
            ts.tv_nsec += (long)(wait % 1000) * 1000000L;
            if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
            pthread_cond_timedwait(&s->cond, &s->mu, &ts);
        } else {
            pthread_cond_wait(&s->cond, &s->mu);
        }
    }
    if (got > 0) { slot->fwd_total += (uint64_t)got; if (slot->fwd_total == (uint64_t)got || got <= 16) { fprintf(stderr, "[stream] fwd kanal=%d gen=%u len=%d total=%llu rx=%llu", slot->channel, h->gen, got, (unsigned long long)slot->fwd_total, (unsigned long long)slot->rx_total); fputc(10, stderr); } } int fin = slot->gen != h->gen || !slot->used || slot->fin_recv || s->dead;
    pthread_mutex_unlock(&s->mu);
    if (got > 0) return (long)got;
    if (fin) return exact ? -1 : 0;
    return -2;
}
long dnstt_enet_read(dnstt_enet_stream *h, uint8_t *buf, size_t len) {
    long r = read_common(h, buf, len, 1, -1);
    return r == -2 ? -1 : r;
}
long dnstt_enet_read_some(dnstt_enet_stream *h, uint8_t *buf, size_t cap) {
    long r = read_common(h, buf, cap, 0, -1);
    return r == -2 ? -1 : r;
}
long dnstt_enet_read_some_timeout(dnstt_enet_stream *h, uint8_t *buf, size_t cap, int timeout_ms) {
    return read_common(h, buf, cap, 0, timeout_ms);
}
int dnstt_enet_close_stream(dnstt_enet_stream *h) {
    if (!h) return -1;
    stream_slot *slot = h->slot;
    dnstt_enet_session *s = slot->sess;
    pthread_mutex_lock(&s->mu);
    if (!slot->used || slot->gen != h->gen || slot->fin_sent) {
        pthread_mutex_unlock(&s->mu); return 0;
    }
    slot->fin_sent = 1;
    int channel = slot->channel;
    pthread_cond_broadcast(&s->cond);
    pthread_mutex_unlock(&s->mu);
    int rc = send_ctrl(s, channel, h->gen, 'F', NULL, 0);
    pthread_mutex_lock(&s->mu);
    maybe_free_slot_locked(slot);
    pthread_mutex_unlock(&s->mu);
    return rc;
}
uint32_t dnstt_enet_stream_id(const dnstt_enet_stream *st) {
    return st ? (uint32_t)st->slot->channel + 1 : 0;
}
void dnstt_enet_kill(dnstt_enet_session *s) {
    if (!s) return;
    s->dead = 1;
    pthread_mutex_lock(&s->mu);
    pthread_cond_broadcast(&s->cond);
    pthread_cond_signal(&s->svc_cond);
    pthread_mutex_unlock(&s->mu);
}
void dnstt_enet_session_free(dnstt_enet_session *s) {
    if (!s) return;
    dnstt_enet_kill(s);
    if (s->svc_started) pthread_join(s->svc_thread, NULL);
    if (s->host) enet_host_destroy(s->host);
    pthread_mutex_lock(&s->psk_mu);
    if (s->psk) dnstt_psk_pkt_free(s->psk);
    s->psk = NULL;
    pthread_mutex_unlock(&s->psk_mu);
    if (!s->is_server) pacer_shared_release(&g_client_pacer);
    out_node *n = s->out_head;
    while (n) { out_node *nx = n->next; free(n->data); free(n); n = nx; }
    for (int i = 0; i < DNSTT_ENET_MAX_STREAMS; i++) free(s->streams[i].buf);
    pthread_mutex_destroy(&s->mu);
    pthread_cond_destroy(&s->cond);
    pthread_mutex_destroy(&s->enet_mu);
    pthread_mutex_destroy(&s->pace_mu);
    pthread_mutex_destroy(&s->psk_mu);
    pthread_cond_destroy(&s->svc_cond);
    pthread_mutex_destroy(&s->flush_mu);
    pthread_mutex_destroy(&s->write_mu);
    free(s);
}
void dnstt_enet_stats(dnstt_enet_session *s, uint32_t *unacked, uint32_t *retrans,
                      uint32_t *queued_bytes) {
    uint32_t u = 0, r = 0, q = 0;
    if (s) {
        pthread_mutex_lock(&s->enet_mu);
        if (s->peer) {
            int m = s->mtu - WIRE_OVERHEAD;
            u = m > 0 ? s->peer->reliableDataInTransit / (uint32_t)m : 0;
            r = s->peer->packetsLost;
            /* Antrean reliable belum terkirim (window penuh):
             * inilah yang dihitung brake tapi dulu tidak terlihat
             * di jurnal — unacked 0 bukan berarti antrean kosong. */
            q = queued_reliable_bytes_locked(s);
        }
        pthread_mutex_unlock(&s->enet_mu);
    }
    if (unacked) *unacked = u;
    if (retrans) *retrans = r;
    if (queued_bytes) *queued_bytes = q;
}
