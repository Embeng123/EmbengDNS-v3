#define _POSIX_C_SOURCE 200809L
#include "dnstt_smux.h"
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <time.h>
#include <pthread.h>
#define SMUX_VER 2
#define CMD_SYN 0
#define CMD_FIN 1
#define CMD_PSH 2
#define CMD_NOP 3
#define CMD_UPD 4
#define MAX_FRAME 32768
#define MAX_STREAM_BUFFER (1024 * 1024)
#define INITIAL_PEER_WINDOW 262144
struct dnstt_smux_stream {
    uint32_t sid;
    uint8_t *buf; size_t buf_len, buf_cap, buf_off;
    uint32_t num_read, incr;
    uint32_t num_written, peer_consumed, peer_window;
    int fin_received, closed;
    dnstt_smux_session *sess;
    /* Daftar kuburan (graveyard): stream yang sudah ditutup tapi
     * memorinya belum boleh dibebaskan — thread pembaca (stream_to_tcp
     * di klien / handle_stream di server) mungkin masih terblokir di
     * read_some dan memegang pointer ini. Lihat close_stream. */
    dnstt_smux_stream *grave_next;
};
struct dnstt_smux_session {
    dnstt_io io;
    uint32_t next_sid; /* mulai 1, +=2 tiap OpenStream (persis Go: sid pertama 3) */
    dnstt_smux_stream *streams[DNSTT_SMUX_MAX_STREAMS];
    pthread_mutex_t mu;
    pthread_cond_t cond; /* disiarkan saat data masuk / FIN / UPD / error */
    pthread_t pump;
    int err, dead;
    int is_server;
    dnstt_smux_stream *accept_q[DNSTT_SMUX_MAX_STREAMS];
    int accept_head, accept_tail, accept_count;
    /* Kuburan: stream yang sudah close_stream tapi belum dibebaskan.
     * Slot di streams[] langsung dibebaskan saat close (supaya stream
     * baru bisa dibuka), tapi memorinya baru dibebaskan di session_free
     * — thread pembaca mungkin masih memegang pointernya. */
    dnstt_smux_stream *graveyard;
    /* Antrean keluar (outbound queue) + thread penulis khusus.
     * DULU semua penulis (relay UDP + tiap pompa TCP) menulis frame
     * langsung lewat io.write_all sambil memegang s->mu — saat KCP
     * menunggu window/backpressure, satu penulis yang macet menahan
     * mu: pompa tidak bisa memproses frame masuk (termasuk UPD yang
     * justru membebaskan window) dan penulis stream lain ikut macet
     * (head-of-line blocking; sesi v2 pertama beku ~4 menit dengan
     * pipa KCP sehat). SEKARANG penulis hanya MENGANTRE frame di
     * bawah mu (cepat, tanpa I/O) dan satu thread penulis yang
     * menguras antrean ke io — blokir KCP hanya menahan thread itu,
     * bukan mu, bukan pompa, bukan penulis lain. Urutan frame tetap
     * FIFO global, jadi urutan per stream terjaga (SYN -> PSH ->
     * FIN) dan frame tidak pernah terpotong/tertukar: hanya thread
     * penulis yang memanggil io.write_all. */
    pthread_t writer;
    struct out_node *out_head, *out_tail;
    size_t out_psh_bytes; /* byte PSH yang mengantre (dibatasi, lihat bawah) */
};
/* Satu frame yang mengantre untuk ditulis thread penulis. Data
 * disalin (pemilik: node) supaya pemanggil boleh membebaskan
 * buffernya begitu antre berhasil. */
struct out_node {
    uint8_t cmd;
    uint32_t sid;
    uint8_t *data; /* NULL bila len == 0 */
    uint16_t len;
    struct out_node *next;
};
/* Batas total byte PSH yang boleh mengantre. Bila penuh, penulis
 * menunggu di cond (mu dilepas saat menunggu) sampai thread penulis
 * menguras — backpressure tetap ada, tapi tidak menahan mu. Frame
 * kendali (SYN/FIN/UPD, 8 byte) tidak dihitung supaya tutup/buka
 * stream dan kabar window tidak pernah macet di belakang antrean. */
#define SMUX_MAX_QUEUED_PSH (1024 * 1024)
static void put_le16(uint8_t *p, uint16_t v) { p[0] = v & 0xff; p[1] = v >> 8; }
static void put_le32(uint8_t *p, uint32_t v) { p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; p[2] = (v >> 16) & 0xff; p[3] = v >> 24; }
static uint16_t get_le16(const uint8_t *p) { return (uint16_t)(p[0] | (p[1] << 8)); }
static uint32_t get_le32(const uint8_t *p) { return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24); }
/* Tulis satu frame ke transport. HANYA dipanggil thread penulis —
 * pemanggil lain harus mengantre lewat enqueue_locked. Tidak
 * memegang s->mu: write_all boleh memblokir lama (backpressure KCP)
 * tanpa menahan pompa/pembaca/penulis lain. */
static int send_frame(dnstt_smux_session *s, uint8_t cmd, uint32_t sid, const uint8_t *data, uint16_t len) {
    uint8_t hdr[8];
    hdr[0] = SMUX_VER; hdr[1] = cmd; put_le16(hdr + 2, len); put_le32(hdr + 4, sid);
    if (s->io.write_all(s->io.ctx, hdr, 8) != 0) return -1;
    if (len && s->io.write_all(s->io.ctx, data, len) != 0) return -1;
    return 0;
}
/* Panggil dengan s->mu terkunci. Antrekan satu frame (menyalin data);
 * tidak pernah memblokir / tidak pernah I/O. Return 0 ok, -1 bila
 * alokasi gagal. Sesi yang sudah mati menolak frame baru. */
static int enqueue_locked(dnstt_smux_session *s, uint8_t cmd, uint32_t sid, const uint8_t *data, uint16_t len) {
    if (s->dead) return -1;
    struct out_node *n = malloc(sizeof *n);
    if (!n) return -1;
    n->cmd = cmd; n->sid = sid; n->len = len; n->next = NULL;
    n->data = NULL;
    if (len) {
        n->data = malloc(len);
        if (!n->data) { free(n); return -1; }
        memcpy(n->data, data, len);
    }
    if (s->out_tail) s->out_tail->next = n; else s->out_head = n;
    s->out_tail = n;
    if (cmd == CMD_PSH) s->out_psh_bytes += len;
    pthread_cond_broadcast(&s->cond); /* bangunkan thread penulis */
    return 0;
}
/* Thread penulis: satu-satunya yang menulis ke io. Menguras antrean
 * FIFO; tiap frame ditulis tanpa memegang mu, jadi blokir KCP di
 * satu frame tidak menahan pompa (UPD/PSH masuk tetap diproses) atau
 * penulis lain (mereka tetap bisa mengantre). Gagal tulis = sesi
 * mati: tandai dead + bangunkan semua yang menunggu. */
static void *writer_main(void *arg) {
    dnstt_smux_session *s = arg;
    for (;;) {
        pthread_mutex_lock(&s->mu);
        while (!s->out_head && !s->dead)
            pthread_cond_wait(&s->cond, &s->mu);
        if (!s->out_head && s->dead) { pthread_mutex_unlock(&s->mu); return NULL; }
        /* Antrean tak kosong: kuras terus walau dead sudah ditandai
         * (frame yang sudah diantre sedapat mungkin tetap terkirim;
         * bila transport sudah mati, write_all gagal dan kita keluar
         * lewat jalur error di bawah). */
        struct out_node *n = s->out_head;
        s->out_head = n->next;
        if (!s->out_head) s->out_tail = NULL;
        if (n->cmd == CMD_PSH) s->out_psh_bytes -= n->len;
        pthread_cond_broadcast(&s->cond); /* ruang antrean bebas */
        pthread_mutex_unlock(&s->mu);
        int rc = send_frame(s, n->cmd, n->sid, n->data, n->len);
        free(n->data);
        free(n);
        if (rc != 0) {
            pthread_mutex_lock(&s->mu);
            s->err = 1; s->dead = 1;
            pthread_cond_broadcast(&s->cond);
            pthread_mutex_unlock(&s->mu);
            return NULL;
        }
    }
}
static dnstt_smux_stream *find_stream(dnstt_smux_session *s, uint32_t sid) {
    for (int i = 0; i < DNSTT_SMUX_MAX_STREAMS; i++)
        if (s->streams[i] && s->streams[i]->sid == sid) return s->streams[i];
    return NULL;
}
static int stream_append(dnstt_smux_stream *st, const uint8_t *data, size_t len) {
    if (st->buf_off > 0 && st->buf_off == st->buf_len) st->buf_off = st->buf_len = 0;
    if (st->buf_len + len > st->buf_cap) {
        if (st->buf_off > 0) { memmove(st->buf, st->buf + st->buf_off, st->buf_len - st->buf_off); st->buf_len -= st->buf_off; st->buf_off = 0; }
        size_t nc = st->buf_cap ? st->buf_cap : 65536;
        while (nc < st->buf_len + len) nc *= 2;
        uint8_t *nb = realloc(st->buf, nc);
        if (!nb) return -1;
        st->buf = nb; st->buf_cap = nc;
    }
    memcpy(st->buf + st->buf_len, data, len); st->buf_len += len;
    return 0;
}
static void *pump_main(void *arg) {
    dnstt_smux_session *s = arg;
    uint8_t hdr[8];
    static __thread uint8_t data[65536];
    for (;;) {
        if (s->io.read_exact(s->io.ctx, hdr, 8) != 0) goto dead;
        uint8_t cmd = hdr[1];
        uint16_t len = get_le16(hdr + 2);
        uint32_t sid = get_le32(hdr + 4);
        if (cmd == CMD_UPD) {
            uint8_t upd[8];
            if (s->io.read_exact(s->io.ctx, upd, 8) != 0) goto dead;
            pthread_mutex_lock(&s->mu);
            dnstt_smux_stream *st = find_stream(s, sid);
            if (st) { st->peer_consumed = get_le32(upd); st->peer_window = get_le32(upd + 4); }
            pthread_cond_broadcast(&s->cond);
            pthread_mutex_unlock(&s->mu);
            continue;
        }
        if (len > 0 && s->io.read_exact(s->io.ctx, data, len) != 0) goto dead;
        pthread_mutex_lock(&s->mu);
        dnstt_smux_stream *st = find_stream(s, sid);
        if (!st && cmd == CMD_SYN && s->is_server) {
            /* stream baru dari client: buat, antrekan untuk accept */
            int slot = -1;
            for (int i = 0; i < DNSTT_SMUX_MAX_STREAMS; i++) if (!s->streams[i]) { slot = i; break; }
            if (slot >= 0 && s->accept_count < DNSTT_SMUX_MAX_STREAMS) {
                st = calloc(1, sizeof *st);
                if (st) {
                    st->sid = sid; st->sess = s; st->peer_window = INITIAL_PEER_WINDOW;
                    s->streams[slot] = st;
                    s->accept_q[s->accept_tail] = st;
                    s->accept_tail = (s->accept_tail + 1) % DNSTT_SMUX_MAX_STREAMS;
                    s->accept_count++;
                }
            }
        }
        if (st) {
            if (cmd == CMD_PSH && len > 0) { if (stream_append(st, data, len) != 0) { pthread_mutex_unlock(&s->mu); goto dead; } }
            else if (cmd == CMD_FIN) st->fin_received = 1;
        }
        pthread_cond_broadcast(&s->cond);
        pthread_mutex_unlock(&s->mu);
    }
dead:
    pthread_mutex_lock(&s->mu);
    s->err = 1; s->dead = 1;
    pthread_cond_broadcast(&s->cond);
    pthread_mutex_unlock(&s->mu);
    return NULL;
}
static int send_upd_locked(dnstt_smux_stream *st) {
    uint8_t upd[8];
    put_le32(upd, st->num_read); put_le32(upd + 4, MAX_STREAM_BUFFER);
    return enqueue_locked(st->sess, CMD_UPD, st->sid, upd, 8);
}
static dnstt_smux_session *smux_new_internal(const dnstt_io *io, int is_server) {
    dnstt_smux_session *s = calloc(1, sizeof *s);
    if (!s) return NULL;
    s->io = *io; s->next_sid = 1; s->is_server = is_server;
    pthread_mutex_init(&s->mu, NULL);
    pthread_cond_init(&s->cond, NULL);
    /* Thread penulis dibuat DULU: bila pembuatan pompa gagal, penulis
     * masih bisa dimatikan bersih (tandai dead + join); sebaliknya
     * bila penulis gagal dibuat sesudah pompa jalan, sesi tak bisa
     * dibebaskan aman (pompa memegang pointer sesi selagi membaca). */
    if (pthread_create(&s->writer, NULL, writer_main, s) != 0) { free(s); return NULL; }
    if (pthread_create(&s->pump, NULL, pump_main, s) != 0) {
        pthread_mutex_lock(&s->mu);
        s->dead = 1;
        pthread_cond_broadcast(&s->cond);
        pthread_mutex_unlock(&s->mu);
        pthread_join(s->writer, NULL);
        free(s);
        return NULL;
    }
    return s;
}
dnstt_smux_session *dnstt_smux_client_new(const dnstt_io *io) {
    return smux_new_internal(io, 0);
}
dnstt_smux_session *dnstt_smux_server_new(const dnstt_io *io) {
    return smux_new_internal(io, 1);
}
dnstt_smux_stream *dnstt_smux_open_stream(dnstt_smux_session *s) {
    pthread_mutex_lock(&s->mu);
    int slot = -1;
    for (int i = 0; i < DNSTT_SMUX_MAX_STREAMS; i++) if (!s->streams[i]) { slot = i; break; }
    if (slot < 0 || s->dead) { pthread_mutex_unlock(&s->mu); return NULL; }
    dnstt_smux_stream *st = calloc(1, sizeof *st);
    if (!st) { pthread_mutex_unlock(&s->mu); return NULL; }
    s->next_sid += 2;
    st->sid = s->next_sid; st->sess = s; st->peer_window = INITIAL_PEER_WINDOW;
    s->streams[slot] = st;
    /* SYN diantre (bukan ditulis langsung): write_all 8 byte pun bisa
     * memblokir bila window KCP penuh — menahannya di bawah mu sama
     * saja mengulang bug head-of-line blocking. */
    int rc = enqueue_locked(s, CMD_SYN, st->sid, NULL, 0);
    if (rc != 0) {
        /* SYN gagal diantre: cabut dari tabel & bebaskan, jangan bocor
         * slot stream + memori (peer tak pernah tahu stream ini ada). */
        s->streams[slot] = NULL;
        pthread_mutex_unlock(&s->mu);
        free(st);
        return NULL;
    }
    pthread_mutex_unlock(&s->mu);
    return st;
}
/* Tulis semua byte (menghormati window peer). 0 = ok.
 *
 * SEMANTIK BARU (perbaikan head-of-line blocking): 0 berarti semua
 * byte sudah DIANTREKAN + window peer sudah dicadangkan untuknya,
 * BUKAN sudah sampai di kabel — thread penulis yang mengirimnya
 * sesudah itu. Ini yang memungkinkan pemanggil (pompa TCP, relay)
 * terus jalan walau KCP sedang macet; urutan byte per stream tetap
 * terjaga karena antrean FIFO dan FIN selalu diantre sesudah PSH.
 * Bila sesi mati di tengah jalan, frame yang sudah diantre tetap
 * dicoba dikirim thread penulis; tulis berikutnya mengembalikan -1.
 *
 * Lock yang dipegang: s->mu HANYA saat memeriksa/mencadangkan window
 * dan mengantre satu potongan frame — tidak pernah selama write_all /
 * backpressure KCP. Saat window peer habis atau antrean penuh,
 * penulis menunggu di cond (mu DILEPAS saat menunggu), jadi pompa
 * tetap bisa memproses UPD masuk yang membebaskan window.
 *
 * Catatan batas: tulis dan tutup stream yang bersamaan pada stream
 * YANG SAMA tetap jadi tanggung jawab pemanggil (satu penulis per
 * stream, seperti semua pemakai di tree ini): bila close_stream
 * menyela di antara dua potongan tulis multi-potong (>32 KB atau
 * window habis), sisa potongan ditolak (-1). Tulis satu potong
 * (<=32 KB, window cukup) bersifat atomik terhadap FIN: seluruhnya
 * terantre sebelum FIN, atau seluruhnya ditolak sesudah FIN. */
int dnstt_smux_write(dnstt_smux_stream *st, const uint8_t *buf, size_t len) {
    dnstt_smux_session *s = st->sess;
    size_t sent = 0;
    pthread_mutex_lock(&s->mu);
    while (sent < len) {
        /* FIN dari peer = half-close ala Go smux: peer berhenti mengirim,
         * tapi kita masih boleh menulis. Gagal hanya bila sesi mati atau
         * stream ini sudah KITA tutup. */
        if (s->dead || st->closed) { pthread_mutex_unlock(&s->mu); return -1; }
        int32_t inflight = (int32_t)(st->num_written - st->peer_consumed);
        if (inflight < 0) { pthread_mutex_unlock(&s->mu); return -1; }
        int32_t win = (int32_t)st->peer_window - inflight;
        if (win <= 0) { pthread_cond_wait(&s->cond, &s->mu); continue; }
        if (s->out_psh_bytes >= SMUX_MAX_QUEUED_PSH) { pthread_cond_wait(&s->cond, &s->mu); continue; }
        size_t chunk = len - sent;
        if ((int64_t)chunk > win) chunk = (size_t)win;
        if (chunk > MAX_FRAME) chunk = MAX_FRAME;
        size_t room = SMUX_MAX_QUEUED_PSH - s->out_psh_bytes;
        if (chunk > room) chunk = room;
        /* Cadangkan window DULU (di bawah mu), baru antre: penulis
         * lain melihat window yang sama dan tidak melebihinya, dan
         * antrean FIFO menjaga urutan potongan stream ini. */
        st->num_written += (uint32_t)chunk;
        if (enqueue_locked(s, CMD_PSH, st->sid, buf + sent, (uint16_t)chunk) != 0) {
            st->num_written -= (uint32_t)chunk; /* batalkan cadangan */
            pthread_mutex_unlock(&s->mu);
            return -1;
        }
        sent += chunk;
    }
    pthread_mutex_unlock(&s->mu);
    return 0;
}
/* Varian non-blokir dari dnstt_smux_write (lihat header): seluruh
 * buffer harus muat di window peer + ruang antrean saat ini, kalau
 * tidak return -1 tanpa mengirim apa pun. Satu-satunya pemakai:
 * jalur relay UDP dari thread pompa datagram. */
int dnstt_smux_write_try_all(dnstt_smux_stream *st, const uint8_t *buf, size_t len) {
    dnstt_smux_session *s = st->sess;
    if (len == 0) return 0;
    pthread_mutex_lock(&s->mu);
    if (s->dead || st->closed) { pthread_mutex_unlock(&s->mu); return -1; }
    int32_t inflight = (int32_t)(st->num_written - st->peer_consumed);
    if (inflight < 0) { pthread_mutex_unlock(&s->mu); return -1; }
    int32_t win = (int32_t)st->peer_window - inflight;
    size_t room = s->out_psh_bytes >= SMUX_MAX_QUEUED_PSH ? 0
        : SMUX_MAX_QUEUED_PSH - s->out_psh_bytes;
    /* Atomik: frame relay setengah terkirim merusak framing di
     * penerima, jadi bila tidak muat seluruhnya, kirim nol byte. */
    if ((int64_t)len > win || len > room) { pthread_mutex_unlock(&s->mu); return -1; }
    size_t sent = 0;
    while (sent < len) {
        size_t chunk = len - sent;
        if (chunk > MAX_FRAME) chunk = MAX_FRAME;
        st->num_written += (uint32_t)chunk;
        if (enqueue_locked(s, CMD_PSH, st->sid, buf + sent, (uint16_t)chunk) != 0) {
            st->num_written -= (uint32_t)chunk; /* batalkan cadangan */
            pthread_mutex_unlock(&s->mu);
            return -1;
        }
        sent += chunk;
    }
    pthread_mutex_unlock(&s->mu);
    return 0;
}
/* Panggil dengan mu terkunci; menerapkan aturan UPD Go. */
static int consume_locked(dnstt_smux_stream *st, size_t take) {
    st->num_read += (uint32_t)take; st->incr += (uint32_t)take;
    if (st->incr >= MAX_STREAM_BUFFER / 2 || st->num_read == (uint32_t)take) {
        st->incr = 0;
        return send_upd_locked(st);
    }
    return 0;
}
dnstt_smux_stream *dnstt_smux_accept_stream(dnstt_smux_session *s) {
    pthread_mutex_lock(&s->mu);
    while (s->accept_count == 0 && !s->dead) pthread_cond_wait(&s->cond, &s->mu);
    if (s->accept_count == 0) { pthread_mutex_unlock(&s->mu); return NULL; }
    dnstt_smux_stream *st = s->accept_q[s->accept_head];
    s->accept_head = (s->accept_head + 1) % DNSTT_SMUX_MAX_STREAMS;
    s->accept_count--;
    /* kabari window awal kita (consumed=0, window=MAX_STREAM_BUFFER) */
    send_upd_locked(st);
    pthread_mutex_unlock(&s->mu);
    return st;
}
long dnstt_smux_read_some(dnstt_smux_stream *st, uint8_t *buf, size_t cap) {
    dnstt_smux_session *s = st->sess;
    pthread_mutex_lock(&s->mu);
    for (;;) {
        size_t avail = st->buf_len - st->buf_off;
        if (avail > 0) {
            size_t take = avail < cap ? avail : cap;
            memcpy(buf, st->buf + st->buf_off, take);
            st->buf_off += take;
            int rc = consume_locked(st, take);
            pthread_mutex_unlock(&s->mu);
            return rc == 0 ? (long)take : -1;
        }
        if (st->fin_received) { pthread_mutex_unlock(&s->mu); return 0; }
        if (s->dead) { pthread_mutex_unlock(&s->mu); return -1; }
        pthread_cond_wait(&s->cond, &s->mu);
    }
}
long dnstt_smux_read_some_timeout(dnstt_smux_stream *st, uint8_t *buf, size_t cap, int timeout_ms) {
    dnstt_smux_session *s = st->sess;
    struct timespec dl;
    clock_gettime(CLOCK_REALTIME, &dl);   /* cond default = CLOCK_REALTIME */
    dl.tv_sec += timeout_ms / 1000;
    dl.tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
    if (dl.tv_nsec >= 1000000000L) { dl.tv_sec++; dl.tv_nsec -= 1000000000L; }
    pthread_mutex_lock(&s->mu);
    for (;;) {
        size_t avail = st->buf_len - st->buf_off;
        if (avail > 0) {
            size_t take = avail < cap ? avail : cap;
            memcpy(buf, st->buf + st->buf_off, take);
            st->buf_off += take;
            int rc = consume_locked(st, take);
            pthread_mutex_unlock(&s->mu);
            return rc == 0 ? (long)take : -1;
        }
        if (st->fin_received) { pthread_mutex_unlock(&s->mu); return 0; }
        if (s->dead) { pthread_mutex_unlock(&s->mu); return -1; }
        int rc = pthread_cond_timedwait(&s->cond, &s->mu, &dl);
        if (rc == ETIMEDOUT) { pthread_mutex_unlock(&s->mu); return -2; }
    }
}
long dnstt_smux_read(dnstt_smux_stream *st, uint8_t *buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        long r = dnstt_smux_read_some(st, buf + got, len - got);
        if (r < 0) return got ? (long)got : -1;
        if (r == 0) break;
        got += (size_t)r;
    }
    return (long)got;
}
/* Perbaikan kebocoran slot (2026-12-09, disetujui Paulina): dulu
 * close_stream cuma kirim FIN + set closed=1, tapi stream TIDAK
 * pernah dihapus dari s->streams[] dan tidak pernah di-free.
 * Setelah 32 stream, open_stream mengembalikan NULL dan koneksi
 * lokal baru (termasuk SSH JSch) langsung ditutup mesin C —
 * JSch mendapat "connection is closed by foreign host".
 * Perbaikan: cabut dari tabel saat close (slot langsung bebas untuk
 * stream baru) dan pindahkan ke kuburan. Memori TIDAK dibebaskan
 * di sini: thread pembaca (stream_to_tcp / handle_stream) mungkin
 * masih terblokir di read_some dan memegang pointer st — free
 * langsung = use-after-free. Kuburan dibebaskan di session_free,
 * saat semua thread pemakai sudah selesai (sama seperti tabel
 * streams[] yang sudah dibebaskan di sana). */
int dnstt_smux_close_stream(dnstt_smux_stream *st) {
    dnstt_smux_session *s = st->sess;
    pthread_mutex_lock(&s->mu);
    int rc = 0;
    if (!st->closed) {
        st->closed = 1;
        /* FIN diantre sesudah semua PSH stream ini (FIFO), bukan
         * ditulis langsung: penulis lain tidak tertahan, dan FIN
         * tidak bisa menyalip data yang sudah diantre. */
        rc = enqueue_locked(s, CMD_FIN, st->sid, NULL, 0);
        /* Cabut dari tabel supaya slotnya bisa dipakai stream baru. */
        for (int i = 0; i < DNSTT_SMUX_MAX_STREAMS; i++)
            if (s->streams[i] == st) { s->streams[i] = NULL; break; }
        /* Pindah ke kuburan; dibebaskan nanti di session_free. */
        st->grave_next = s->graveyard;
        s->graveyard = st;
    }
    pthread_mutex_unlock(&s->mu);
    return rc;
}
uint32_t dnstt_smux_stream_id(const dnstt_smux_stream *st) { return st->sid; }
void dnstt_smux_session_free(dnstt_smux_session *s) {
    if (!s) return;
    /* Tandai mati + bangunkan thread penulis: ia menguras sisa antrean
     * (bila transport masih hidup) lalu keluar, atau keluar langsung
     * bila antrean kosong. Join penulis DULU, baru pompa — keduanya
     * memegang pointer sesi. PRASYARAT (sama seperti pompa): pemanggil
     * SUDAH membunuh transport sebelum memanggil free, sehingga
     * write_all/read pompa yang macet gagal dan kedua thread pasti
     * keluar (di server: session_kill menandai KCP mati sebelum
     * session_trampoline memanggil free; di client proses berakhir
     * tanpa memanggil free). */
    pthread_mutex_lock(&s->mu);
    s->dead = 1; s->err = 1;
    pthread_cond_broadcast(&s->cond);
    pthread_mutex_unlock(&s->mu);
    pthread_join(s->writer, NULL);
    pthread_join(s->pump, NULL);
    /* Bebaskan sisa antrean yang tak sempat terkirim (mis. transport
     * mati di tengah jalan). */
    struct out_node *n = s->out_head;
    while (n) { struct out_node *nx = n->next; free(n->data); free(n); n = nx; }
    for (int i = 0; i < DNSTT_SMUX_MAX_STREAMS; i++) if (s->streams[i]) { free(s->streams[i]->buf); free(s->streams[i]); }
    /* Bebaskan kuburan (stream yang ditutup semasa sesi hidup). */
    dnstt_smux_stream *g = s->graveyard;
    while (g) { dnstt_smux_stream *nx = g->grave_next; free(g->buf); free(g); g = nx; }
    free(s);
}
