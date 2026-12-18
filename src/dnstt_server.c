#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#include "dnstt_server.h"
#include "dnstt_dgram.h"
#include "dnstt_enet.h"
#include "dnstt_psk.h"
#include "dnstt_enet.h"
#include "dnstt_udp_relay.h"
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <pthread.h>
#include <stdatomic.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <sys/socket.h>

#define IDLE_TIMEOUT_MS (2 * 60 * 1000)   /* enet idleTimeout Go */
#define SESSION_TIMEOUT_MS (2 * IDLE_TIMEOUT_MS) /* QueuePacketConn: idleTimeout*2 */
#define MAX_RESPONSE_DELAY_MS 50         /* maxResponseDelay Go = 1000.
                                           * Dipangkas (tuning 2026-12-06): client kita
                                           * kini polling idle <=1,5 dtk (bukan 10 dtk
                                           * ala Go), jadi menahan response 1 detik
                                           * kebanyakan hanya menambah latensi. 400 ms
                                           * masih menangkap data yang datang sesaat
                                           * setelah query; trade-off-nya: poll yang
                                           * kosong lebih cepat dijawab kosong.
                                           * Dipangkas lagi ke 150 ms (fluktuasi #68,
                                           * 2026-12-11): RTO minimum build ini
                                           * 30 ms, RTO efektif ~150-300 ms — menahan
                                           * 400 ms berarti server rutin memicu
                                           * kirim-ulang atas segmen yang sudah
                                           * diterimanya (badai retransmit puluhan
                                           * ribu). 150 ms berada di batas bawah RTO
                                           * efektif: balasan (kosong) biasanya tiba
                                           * sebelum RTO memicu kirim-ulang. */
#define QUEUE_SIZE 384                   /* >= jendela kirim KCP terbesar
                                           * (2048, dnstt_kcp_set_window di
                                           * server_main + nocwnd). Audit
                                           * 2026-12-12 menaikkannya 128->512
                                           * menyamai jendela saat itu: satu
                                           * respons EDNS 4096 mode AAAA ~19
                                           * segmen, antrean 128 hanya
                                           * menampung ~6-7 respons, server
                                           * membuang segmennya sendiri saat
                                           * burst lalu retransmit membanjiri
                                           * antrean yang sama. Kini client
                                           * berjendela 1024/2048 (mode record
                                           * besar) butuh antrean sebesar
                                           * jendelanya, kalau tidak burst
                                           * downlink dibuang di sini.
                                           * Memori: node dialokasi hanya saat
                                           * terisi (queue_push malloc per
                                           * paket); penuh = 2048 paket
                                           * <=~950 B =~1,9 MB per CID
                                           * (+ overhead node/malloc ~64 KB),
                                           * dan antrean dibebaskan saat sesi
                                           * terakhir CID itu berakhir
                                           * (purge_queues_if_last) + sesi per
                                           * CID dibatasi di bawah, jadi tidak
                                           * tumbuh tanpa batas. Penuh tetap
                                           * buang + hitung drop_enet_queue. */
#define DGRAM_QUEUE_MAX 24                /* dulu 256: kedaluwarsa fragmen 1 dtk
                                           * + maks ~1 fragmen penuh/respons
                                           * datagram = antrean 256 butuh 256
                                           * QPS datagram untuk drain sebelum
                                           * basi (lapangan 2026-12-16: antre
                                           * kumulatif 14153, ke-client 14079,
                                           * antre-penuh 160). 64 sudah >3x
                                           * lantai pacer 20 QPS. Enqueue
                                           * all-or-nothing per balasan +
                                           * purge basi di sisi push (lihat
                                           * dgram_recv_main). */               /* antrean downstream datagram per CID.
                                           * Satu
                                           * datagram 1200 byte di mode A butuh 240
                                           * fragmen (5 byte plaintext/fragmen) —
                                           * plafon 128 akan membuang separuhnya
                                           * sebelum sempat terkirim. */
#define RECORD_QUEUE_MAX 2048              /* query menunggu respons (jitter
                                           * fix 2026-12-15, dulu 100): client
                                           * 2 terowongan x cap in-flight 128
                                           * = 256 query sah bisa berjalan
                                           * bersamaan, jadi plafon 100
                                           * membuang query sah di server
                                           * (drop_record_queue) — client
                                           * melihatnya sebagai loss, slot
                                           * in-flight tertahan 2 dtk, cap
                                           * runtuh, datagram ikut gugur.
                                           * 384 = 256 + margin sesi lain.
                                           * Antrean dalam tidak berarti
                                           * jawaban basi berlama-lama:
                                           * send_record berhenti menunggu
                                           * begitu ada record lain antre,
                                           * dan rq_pop mendahulukan record
                                           * datagram (batas umur kepala
                                           * antrean 100 ms anti-kelaparan). */
#define HANDSHAKE_TIMEOUT_MS 65000        /* audit 2026-12-12: sesi yang
                                           * handshake PSK-nya tidak selesai
                                           * dalam 15 dtk dibunuh (dulu: tanpa
                                           * deadline, zombie sampai timeout
                                           * sesi 240 dtk). 15 dtk = batas atas
                                           * rentang audit; trial client per
                                           * tipe record 7 dtk, jadi handshake
                                           * sah yang akan berhasil praktis
                                           * selalu selesai jauh sebelum ini. */
#define MAX_SESSIONS_PER_CID 4            /* audit 2026-12-12: batas sesi per
                                           * ClientID; conv baru saat batas
                                           * tercapai membunuh conv tertua CID
                                           * yang sama. Client sah: tiap
                                           * terowongan = dnstt_session_new =
                                           * CID acak + conv acak sendiri
                                           * (dnstt_session.c sys_rng cid/conv),
                                           * 2 terowongan paralel = 2 CID beda,
                                           * reconnect = CID baru — jadi batas
                                           * 4 per CID tidak pernah menyentuh
                                           * terowongan sah, hanya menahan
                                           * tumpukan zombie satu CID. */
#define MAX_SESSIONS_TOTAL 128           /* cap global sesi server */
#define MAX_UNAUTH_SESSIONS 32           /* cap sesi belum handshake:
                                           * paket sampah tidak boleh
                                           * memaksa alokasi tanpa batas */

static void srv_log(const char *fmt, ...) {
    char buf[512];
    va_list ap; va_start(ap, fmt);
    vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    time_t t = time(NULL);
    struct tm tmv; localtime_r(&t, &tmv);
    fprintf(stderr, "%04d/%02d/%02d %02d:%02d:%02d %s\n",
            tmv.tm_year + 1900, tmv.tm_mon + 1, tmv.tm_mday,
            tmv.tm_hour, tmv.tm_min, tmv.tm_sec, buf);
}

/* Cache dnstt_server_mode_capacity (audit 2026-12-12): fungsi itu
 * binary-search + malloc 64KB + build response belasan kali, dan dulu
 * dipanggil ulang untuk SETIAP record di send_record (jalur panas).
 * Hasilnya murni fungsi (mode, limit) yang deterministik, jadi cache
 * eksak per pasangan itu aman dan tidak mengubah anggaran apa pun.
 * Cache di sini (bukan di dnstt_dns.c bersama) supaya perubahan murni
 * sisi server; client/APK tidak tersentuh. */
static int mode_capacity_cached(dnstt_mode mode, int limit) {
    static struct { int mode, limit, cap, valid; } cache[64];
    static pthread_mutex_t cache_mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_lock(&cache_mu);
    for (int i = 0; i < 64; i++)
        if (cache[i].valid && cache[i].mode == (int)mode && cache[i].limit == limit) {
            int cap = cache[i].cap;
            pthread_mutex_unlock(&cache_mu);
            return cap;
        }
    pthread_mutex_unlock(&cache_mu);
    int cap = dnstt_server_mode_capacity(mode, limit);   /* di luar kunci */
    pthread_mutex_lock(&cache_mu);
    for (int i = 0; i < 64; i++)
        if (!cache[i].valid) {
            cache[i].mode = (int)mode; cache[i].limit = limit;
            cache[i].cap = cap; cache[i].valid = 1;
            break;
        }
    pthread_mutex_unlock(&cache_mu);
    return cap;
}

/* Budget qname-aware per record (audit 2026-12-16): capacity
 * worst-case mengasumsikan qname 255 oktet, padahal poll kosong
 * 48 oktet / ACK ~93 — slack wire 207/162 B terbuang di cap 1232.
 * Bucket question_len dibulatkan ke atas kelipatan 32 (konservatif,
 * rugi <32 B) supaya cache tidak meledak: qi sintetis = question
 * aktual disisipi label padding sebelum suffix domain, wire-nya
 * persis bucket. Hanya mode clamp by.U yang memakai ini (limit
 * <=1232); mode raw besar tetap capacity worst-case. */
static int mode_budget_qname(dnstt_mode mode, int limit,
                             const dnstt_query_info *qi) {
    if (limit > 1232) return mode_capacity_cached(mode, limit);
    int bucket = (int)((qi->question_len + 31) / 32);
    int suffix = (int)(qi->qname_wire_len - qi->domain_wire_off);
    static struct { int mode, limit, bucket, suffix, has_opt, cap, valid; } cache[256];
    static pthread_mutex_t cache_mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_lock(&cache_mu);
    for (int i = 0; i < 256; i++)
        if (cache[i].valid && cache[i].mode == (int)mode &&
            cache[i].limit == limit && cache[i].bucket == bucket &&
            cache[i].suffix == suffix && cache[i].has_opt == qi->has_opt) {
            int cap = cache[i].cap;
            pthread_mutex_unlock(&cache_mu);
            return cap;
        }
    pthread_mutex_unlock(&cache_mu);
    dnstt_query_info sq = *qi;
    int pad = bucket * 32 - (int)qi->question_len;
    if (pad > 0 && qi->question_len + (size_t)pad <= sizeof sq.question) {
        /* Sisipkan label padding (1 byte panjang + pad-1 char)
         * tepat sebelum suffix domain; question sesudahnya
         * (domain+type/class) bergeser utuh. */
        size_t off = qi->domain_wire_off;
        memmove(sq.question + off + pad, sq.question + off,
                qi->question_len - off);
        sq.question[off] = (uint8_t)(pad - 1);
        memset(sq.question + off + 1, 'a', (size_t)(pad - 1));
        sq.question_len += (size_t)pad;
        sq.qname_wire_len += (size_t)pad;
        sq.domain_wire_off += (size_t)pad;
    }
    int cap = dnstt_server_mode_capacity_qi(mode, limit, &sq);
    pthread_mutex_lock(&cache_mu);
    static int next_slot;
    int i = next_slot; next_slot = (next_slot + 1) % 256;
    cache[i].mode = (int)mode; cache[i].limit = limit;
    cache[i].bucket = bucket; cache[i].suffix = suffix;
    cache[i].has_opt = qi->has_opt; cache[i].cap = cap; cache[i].valid = 1;
    pthread_mutex_unlock(&cache_mu);
    return cap;
}

/* MTU sesi untuk satu mode: rumus yang sama saat sesi dibuat maupun
 * saat promosi mode (a->aaaa dst). Non-TXT/ATXT dikunci room EDNS
 * lantai 512 supaya segmen selalu muat anggaran respons berapa pun
 * yang resolver iklankan belakangan (lihat komentar pembuatan sesi). */

/* Batas wire respons per mode. Mode jalur by.U (A/AAAA/NAPTR/MX/
 * SRV/PTR/CNAME) dijepit 1232 (DNS Flag Day, aman MTU IPv6 1280) TANPA pengecualian EDNS 4096:
 * lapangan 2026-12-16 19:20 resolver meneruskan EDNS 4096 utuh,
 * respons terisi sampai wire ~4096 B, terfragmentasi UDP di
 * seluler dan hilang merata — handshake/ping kecil lolos,
 * downstream tidak ter-ACK (unacked 1916, retrans 1309,
 * ping 2352 ms). Mode raw besar (TXT/HTTPS/dll) tidak dijepit:
 * jalur XL/Ilped terbukti sanggup respons besar. */
static int response_limit(dnstt_mode mode, int edns) {
    int limit = edns < 4096 ? edns : 4096;
    if ((mode == DNSTT_MODE_A || mode == DNSTT_MODE_AAAA ||
         mode == DNSTT_MODE_NAPTR || mode == DNSTT_MODE_MX ||
         mode == DNSTT_MODE_SRV || mode == DNSTT_MODE_PTR ||
         mode == DNSTT_MODE_CNAME) && limit > 1024)
        limit = 1024;
    return limit;
}

static int mode_small_downstream(dnstt_mode mode) {   return mode == DNSTT_MODE_A || mode == DNSTT_MODE_AAAA ||          mode == DNSTT_MODE_NAPTR || mode == DNSTT_MODE_MX ||          mode == DNSTT_MODE_SRV || mode == DNSTT_MODE_PTR ||          mode == DNSTT_MODE_CNAME; } /* Lapangan #157: respons ENet besar mode kecil (plen 405/567) hilang/tag  * gagal, respons <=240 lolos (handshake/greeting/CONNECT). Cap ENet  * downstream hanya mode kecil; mode besar tetap adaptif. Datagram tidak  * dicap di sini, fragmennya tetap adaptif per mode. */ static int downstream_enet_budget(dnstt_mode mode, int edns) {   int b = mode_capacity_cached(mode, response_limit(mode, edns));   if (mode_small_downstream(mode) && b > 80) b = 80;   return b; } static int session_mode_mtu(int max_udp, dnstt_mode mode,
                            int requester_payload) {
    int mtu = dnstt_server_mode_mtu(mode, max_udp, requester_payload);
    if (mode != DNSTT_MODE_TXT && mode != DNSTT_MODE_ATXT) {
        int cap = mode_capacity_cached(mode, 512);
        int room = cap - (dnstt_mode_framed(mode) ? 2 : 0)
                 - dnstt_mode_chunk_pad(mode);
        if (room > 0 && mtu > room) mtu = room;
        if (mtu < 50) mtu = 50;
    }
    return mtu;
}

/* ---------- antrean downstream per ClientID ---------- */
typedef struct pkt_node { uint8_t *data; size_t len; uint32_t queued_ms; struct pkt_node *next; } pkt_node;
typedef struct cid_queue {
    uint8_t cid[8];
    pkt_node *head, *tail; int count;
    uint8_t *stash; size_t stash_len;         /* 1 paket (ala Stash Go) */
    uint32_t stash_ms;
    uint64_t queued_total, packed_total, sent_resp, sent_bytes, dropped_total;  struct cid_queue *next;
} cid_queue;

/* ---------- antrean downstream datagram per ClientID ----------
 * TERPISAH dari antrean KCP di atas (jangan campur: send_record
 * datagram tidak boleh menarik paket KCP, dan sebaliknya). Hidup di
 * level server (bukan srv_session) supaya send thread tetap bisa
 * mengaksesnya sesudah sesi mati — persis alasan cid_queue. Isinya
 * fragmen-fragmen terenkripsi (siap kirim), bukan datagram utuh. */
typedef struct dgram_node { uint8_t *data; size_t len; uint32_t queued_ms;
                            struct dgram_node *next; } dgram_node;
typedef struct dgram_queue {
    uint8_t cid[8];
    dgram_node *head, *tail; int count;
    uint8_t *stash; size_t stash_len;         /* 1 fragmen */
    uint32_t stash_ms;   /* kapan fragmen di-stash (kedaluwarsa stash) */
    uint32_t stash_log_ms; /* log stash terakhir (redam spam poll) */
    struct dgram_queue *next;
} dgram_queue;

/* ---------- sesi (ClientID, conv) ---------- */
/* Penghitung byte per-stream (diagnostik 2026-12-09): "naik" = byte dari
 * tunnel (client) yang ditulis ke upstream, "turun" = byte dari upstream
 * yang dikirim ke tunnel. Counter diakses atomik (dua thread relay
 * menulis, snapshot/final membaca); node-nya hidup di daftar sesi
 * (di bawah tab_mu) selama stream berjalan, jadi snapshot selalu
 * melihat node yang valid. */
typedef struct stream_stats {
    uint32_t conv, sid;
    uint64_t up, down;
    uint64_t rep_up, rep_down;   /* nilai terakhir yang dilog snapshot */
    struct stream_stats *next;
} stream_stats;
typedef struct srv_session {
    uint8_t cid[8]; uint32_t conv;
    dnstt_enet_session *ks;
    struct enet_out_ctx *kc;          /* konteks output KCP; dibebaskan thread sesi */
    int jobs;                        /* stream_trampoline aktif (di bawah tab_mu) */
    stream_stats *streams;           /* stream hidup + counter byte (di bawah tab_mu) */
    dnstt_mode mode;                 /* mode sesi (hasil resolusi auto) */
    /* Identitas query hello pembentuk sesi (diagnosa mode=a
     * 2026-12-16: sesi hanya lahir dari hello PSK valid, jadi
     * alamat sumber + qtype + EDNS query itu membedakan klien
     * Daniel dari pengguna PSK bersama lain / APK lama). Alamat
     * = egress resolver yang mengantar query ke server. */
    uint8_t src_addr[64]; size_t src_len;
    uint16_t hello_qtype; int hello_edns;
    uint32_t last_seen_ms;
    int dying, in_table, ks_freed;
    /* --- jalur datagram murni v2 (lazy) ---
     * Kunci + cipher diturunkan di session_trampoline sesudah handshake
     * PSK berhasil (dgram_ready=1; tanpa itu semua penanganan datagram
     * nonaktif, fail-closed, TCP tetap jalan). Soket UDP, thread
     * penerima, peta peer, dan reassembler DIBUAT MALAS saat query
     * datagram pertama untuk CID ini tiba (dgram_ensure, dari
     * dnstt_server_input) — datagram pertama tidak butuh setup /
     * round-trip tambahan apa pun di level datagram. Cipher up hanya
     * dipakai thread input (di bawah tab_mu), cipher down hanya thread
     * penerima; dgram_next_id hanya thread penerima (atomik). */
    uint8_t dgram_key[32];
    int dgram_ready;
    dnstt_dgram_cipher *dgram_up, *dgram_down;
    pthread_mutex_t dgram_cipher_mu; /* swap cipher re-key vs pakai */
    pthread_mutex_t dgram_mu;        /* peer map + reassembler sesi ini;
                                      * urutan kunci tab_mu -> dgram_mu
                                      * -> dgram_cipher_mu */
    dnstt_dgram_reasm *dgram_reasm;  /* NULL sampai query datagram pertama */
    uint32_t dgram_next_id;          /* counter dgram_id balasan downstream */
    dnstt_udp_transport *dgram_tp;   /* NULL sampai query datagram pertama */
    dnstt_dgram_peer_map dgram_peers;
    /* Penghitung datagram (diagnostik, di bawah tab_mu): kueri .d0.
     * masuk / fragmen berhasil didekripsi / datagram utuh dikirim ke
     * tujuan / fragmen downstream yang dibuang karena antrean penuh
     * (diagnosa #66 — tanpa ini 66% balasan hilang tidak bisa
     * dibedakan dari antrean penuh). Hanya angka, tanpa isi datagram.
     * Dibaca snapshot berkala di bawah (satu baris per sesi tiap
     * ~10 dtk). */
    uint64_t dgram_q, dgram_frag, dgram_sent, dgram_qfull;
    uint64_t dgram_rep_q, dgram_rep_frag, dgram_rep_sent, dgram_rep_qfull;
    /* Mode + batas EDNS query datagram terakhir sesi ini dan budget
     * plaintext fragmen downstream hasil hitungannya (di bawah
     * tab_mu; diperbarui tiap query .d0. masuk, dibaca thread
     * penerima balasan). Budget mengikuti kapasitas respons
     * mode+EDNS aktual (dulu selalu lantai 512: fragmen AAAA 83
     * byte, balasan TURN pecah 4), diplafon
     * DNSTT_DGRAM_DOWN_FRAG_CAP. 0 = belum ada query datagram /
     * mode tidak bisa bawa datagram. */
    dnstt_mode dgram_mode;
    int dgram_limit;     /* EDNS query datagram terakhir */
    /* Jendela geser 30 dtk EDNS teramati (clamp resolver
     * 2026-12-12): resolver by.U menulis ulang OPT SEBAGIAN query
     * ke ~1024 sementara query lain tetap 1232. Fragmen yang
     * dibuat dari EDNS terakhir (1232: plaintext 458, cost 495)
     * tidak muat di respons clamp (budget AAAA 390) dan menyumbat
     * stash. Jadi budget fragmen mengikuti EDNS MINIMUM yang
     * teramati dalam 30 dtk terakhir, bukan query terakhir:
     * 30 ember 1-detik, tiap ember menyimpan EDNS terkecil detik
     * itu. Plafon plaintext 512 tetap. dgram_edns_min/max =
     * rentang EDNS sepanjang sesi (buat log stash). Di bawah
     * tab_mu, hanya query datagram yang mengisi. */
    struct { uint32_t sec; int limit; } dgram_edns_win[30];
    int dgram_edns_win_min;  /* minimum jendela 30 dtk terakhir */
    int dgram_edns_min, dgram_edns_max;
    int dgram_plain_limit;   /* win_min yang dipakai dgram_down_plain */
    size_t dgram_down_plain;
    /* Penghitung downstream datagram (diagnostik TURN 2026-12-12,
     * log server saja, tanpa IP tujuan): balasan diterima transport
     * / dibuang peer tak dikenal / fragmen diantrekan / fragmen
     * terkirim ke client / fragmen dibuang lain. Ditulis thread
     * penerima + send thread (atomik), dibaca snapshot berkala. */
    uint64_t dgram_down_rx, dgram_down_unknown, dgram_down_queued;
    uint64_t dgram_down_to_client, dgram_down_dropped;
    uint64_t dgram_rep_down_rx, dgram_rep_down_unknown, dgram_rep_down_queued;
    uint64_t dgram_rep_down_to_client, dgram_rep_down_dropped;
    /* Kebijakan egress UDP tahap 2 (diinisialisasi saat sesi
     * dibuat): bucket datagram-utuh+byte dipakai BERSAMA jalur
     * datagram dan relay sesi ini (fallback client tidak
     * menggandakan jatah / mengalahkan blokir), bucket fragmen
     * membatasi fragmen terdekripsi (banjir fragmen tak lengkap
     * tidak lolos lewat celah datagram-utuh). Counter blokir /
     * rate hanya masuk log server (snapshot). */
    dnstt_udp_rate egress_rate;
    dnstt_udp_rate frag_rate;
    uint64_t dgram_rep_blocked, dgram_rep_rate;
    uint64_t down_rep_queued, down_rep_packed, down_rep_resp, down_rep_bytes;  uint32_t created_ms;         /* lahir sesi (pilih zombie tertua per CID) */
    int hs_done;                 /* handshake PSK selesai */
    struct srv_session *next;
} srv_session;

typedef struct enet_out_ctx { struct dnstt_server *sv; uint8_t cid[8]; int dup_down; } enet_out_ctx;

struct dnstt_server {
    dnstt_server_transport tp;
    char domain[256];
    uint8_t psk[32];
    char upstream[256];
    dnstt_mode mode;                 /* konfigurasi: tetap atau AUTO */
    int max_udp;
    dnstt_udp_transport_factory udp_factory;  /* NULL = soket UDP beneran */
    void *udp_factory_ctx;
    volatile int dead;
    /* tabel sesi */
    pthread_mutex_t tab_mu;
    srv_session *sessions;
    /* antrean downstream */
    pthread_mutex_t dq_mu;
    cid_queue *queues;
    /* antrean downstream datagram (terpisah dari antrean KCP) */
    pthread_mutex_t dg_mu;
    dgram_queue *dgram_queues;
    /* antrean record untuk send thread */
    pthread_mutex_t rq_mu;
    struct record *rq_head, *rq_tail; int rq_count;
    int rq_dgram_streak; /* record datagram beruntun terakhir (fairness) */
    pthread_t send_thread, reaper_thread;
    /* Counter buang antrean (audit 2026-12-12): dulu queue_push dan
     * antrean record membuang diam-diam. Diakses atomik; dilog berkala
     * ringkas oleh snapshot_streams hanya bila berubah. */
    uint64_t drop_enet_queue, drop_record_queue;
    uint64_t drop_rep_enet, drop_rep_record;   /* terakhir dilog (reaper saja) */
};

typedef struct record {
    dnstt_query_info qi;
    uint8_t addr[64]; size_t addr_len;
    uint8_t cid[8]; int cid_valid;
    int is_dgram;                    /* query datagram v2 (label "d0") */
    int nodata;                      /* jawab NODATA kosong (duplikat A) */
    uint32_t queued_ms;              /* kapan masuk antrean record */
    struct record *next;
} record;


/* NODATA murni duplikat A: QR=1 AA=1 RCODE=0 AN/NS/AR=0, tanpa
 * SOA/OPT (anti negative-cache RFC 2308). Dijawab LANGSUNG di
 * jalur input, tidak masuk antrean send thread: duplikat A
 * menggandakan jumlah record, mengantrekannya di belakang bulk
 * downstream hanya menunda respons asli (test carrier
 * 2026-12-16 echo tunnel kedua kelaparan). */
static void send_nodata(dnstt_server *sv, record *rec) {
    uint8_t wire[8192];
    dnstt_query_info qi = rec->qi;
    qi.rcode = 0; qi.badvers = 0; qi.has_opt = 0;
    int w = dnstt_server_build_error(&qi, wire, sizeof wire);
    if (w > 0) sv->tp.send_wire(sv->tp.ctx, rec->addr, rec->addr_len,
                                wire, (size_t)w);
}

/* ---------- util antrean downstream ---------- */
static cid_queue *queue_for(dnstt_server *sv, const uint8_t cid[8], int create) {
    /* panggil dengan dq_mu terkunci */
    for (cid_queue *q = sv->queues; q; q = q->next)
        if (memcmp(q->cid, cid, 8) == 0) return q;
    if (!create) return NULL;
    cid_queue *q = calloc(1, sizeof *q);
    if (!q) return NULL;
    memcpy(q->cid, cid, 8);
    q->next = sv->queues; sv->queues = q;
    return q;
}
static int queue_push(dnstt_server *sv, const uint8_t cid[8], const uint8_t *pkt, size_t len) {
    pthread_mutex_lock(&sv->dq_mu);
    cid_queue *q = queue_for(sv, cid, 1);
    int rc = -1;
    if (q && q->count < QUEUE_SIZE) {
        pkt_node *n = malloc(sizeof *n);
        if (n) {
            n->data = malloc(len ? len : 1);
            if (n->data) { memcpy(n->data, pkt, len); n->len = len;
                n->queued_ms = dnstt_now_ms(); n->next = NULL;
                /* Prioritas paket kecil <=128 B di depan bulk:
                 * mengacak urutan reliable ENet dan memecah echo
                 * TCP di test_dgram_server (2026-12-16). Prioritas
                 * ACK server lewat skip-scan send_record saja. */
                if (len <= 128) { pkt_node **pp = &q->head; while (*pp && (*pp)->len <= 128) pp = &(*pp)->next; n->next = *pp; *pp = n; if (!n->next) q->tail = n; } else if (q->tail) { q->tail->next = n; q->tail = n; } else { q->head = n; q->tail = n; } 
                q->count++; rc = 0;
            } else free(n);
        }
    }
    pthread_mutex_unlock(&sv->dq_mu);
    if (rc != 0) __atomic_add_fetch(&sv->drop_enet_queue, 1, __ATOMIC_RELAXED);
    return rc;   /* penuh = buang (KCP kirim ulang), kini terhitung */
}
static pkt_node *queue_pop(dnstt_server *sv, const uint8_t cid[8]) {
    pthread_mutex_lock(&sv->dq_mu);
    cid_queue *q = queue_for(sv, cid, 0);
    pkt_node *n = NULL;
    if (q && q->head) {
        n = q->head; q->head = n->next;
        if (!q->head) q->tail = NULL;
        q->count--;
    }
    pthread_mutex_unlock(&sv->dq_mu);
    return n;
}
/* Kembalikan paket ENet yang dilewati send_record (tidak muat di
 * sisa budget, paket lebih kecil di belakangnya dikemas duluan)
 * ke kepala antrean dengan urutan asal. Cermin
 * dgram_queue_requeue_front: tanpa ini satu paket besar jadi
 * head-of-line blocking untuk semua paket di belakangnya. */
static void queue_requeue_front(dnstt_server *sv, const uint8_t cid[8],
                                uint8_t **pkts, size_t *lens,
                                uint32_t *queued_mss, int n) {
    if (n <= 0) return;
    pthread_mutex_lock(&sv->dq_mu);
    cid_queue *q = queue_for(sv, cid, 1);
    int first = 0;
    if (q && !q->stash) {
        q->stash = pkts[0]; q->stash_len = lens[0];
        q->stash_ms = queued_mss[0] ? queued_mss[0] : dnstt_now_ms();
        first = 1;
    }
    for (int i = n - 1; i >= first; i--) {
        pkt_node *node = q ? malloc(sizeof *node) : NULL;
        if (!node) { free(pkts[i]); continue; }
        node->data = pkts[i]; node->len = lens[i];
        node->queued_ms = queued_mss[i] ? queued_mss[i] : dnstt_now_ms();
        node->next = q->head; q->head = node;
        if (!q->tail) q->tail = node;
        q->count++;
    }
    pthread_mutex_unlock(&sv->dq_mu);
}
static int enet_output(const uint8_t *pkt, size_t len, void *user) {
    enet_out_ctx *kc = user;
    int rc = queue_push(kc->sv, kc->cid, pkt, len); if (rc == 0 && kc->dup_down && len > 64 && len <= 128) queue_push(kc->sv, kc->cid, pkt, len);  if (rc == 0) { pthread_mutex_lock(&kc->sv->dq_mu); cid_queue *q = queue_for(kc->sv, kc->cid, 0); if (q) q->queued_total++; pthread_mutex_unlock(&kc->sv->dq_mu); }  return rc;
}

/* ---------- util antrean downstream datagram ---------- */
static dgram_queue *dgram_queue_for(dnstt_server *sv, const uint8_t cid[8], int create) {
    /* panggil dengan dg_mu terkunci */
    for (dgram_queue *q = sv->dgram_queues; q; q = q->next)
        if (memcmp(q->cid, cid, 8) == 0) return q;
    if (!create) return NULL;
    dgram_queue *q = calloc(1, sizeof *q);
    if (!q) return NULL;
    memcpy(q->cid, cid, 8);
    q->next = sv->dgram_queues; sv->dgram_queues = q;
    return q;
}
/* Enqueue SATU fragmen terenkripsi. Return 0 ok, 1 bila antrean penuh
 * (buang — pemanggil menghitungnya ke dgram_qfull), -1 bila malloc
 * gagal. */
static int dgram_queue_push(dnstt_server *sv, const uint8_t cid[8], const uint8_t *frag, size_t len) {
    pthread_mutex_lock(&sv->dg_mu);
    dgram_queue *q = dgram_queue_for(sv, cid, 1);
    int rc = -1;
    if (q && q->count >= DGRAM_QUEUE_MAX) {
        rc = 1; /* penuh = buang (diagnosa #66: dihitung pemanggil) */
    } else if (q) {
        dgram_node *n = malloc(sizeof *n);
        if (n) {
            n->data = malloc(len ? len : 1);
            if (n->data) { memcpy(n->data, frag, len); n->len = len;
                n->queued_ms = dnstt_now_ms(); n->next = NULL;
                /* Fast-track balasan kecil (DNS/STUN, plaintext
                 * <250 B = fragmen <=285 B): jangan antre di
                 * belakang fragmen QUIC penuh sampai kedaluwarsa
                 * 1 dtk. Urutan fragmen tidak penting (reassembly
                 * per idx). Sisipkan sesudah fragmen kecil yang
                 * sudah di kepala. */
                if (len <= 285 && q->head && q->head->len > 285) {
                    n->next = q->head; q->head = n;
                } else if (len <= 285 && q->head) {
                    dgram_node *ins = q->head;
                    while (ins->next && ins->next->len <= 285) ins = ins->next;
                    n->next = ins->next; ins->next = n;
                    if (!n->next) q->tail = n;
                } else {
                    if (q->tail) q->tail->next = n; else q->head = n;
                    q->tail = n;
                }
                q->count++; rc = 0;
            } else free(n);
        }
    }
    pthread_mutex_unlock(&sv->dg_mu);
    return rc;
}
static dgram_node *dgram_queue_pop(dnstt_server *sv, const uint8_t cid[8]) {
    pthread_mutex_lock(&sv->dg_mu);
    dgram_queue *q = dgram_queue_for(sv, cid, 0);
    dgram_node *n = NULL;
    if (q && q->head) {
        n = q->head; q->head = n->next;
        if (!q->head) q->tail = NULL;
        q->count--;
    }
    pthread_mutex_unlock(&sv->dg_mu);
    return n;
}
/* Catat EDNS satu query datagram ke jendela geser sesi; return
 * EDNS minimum 30 dtk terakhir (termasuk query ini). Panggil
 * dengan tab_mu terkunci. */
static int dgram_edns_observe(srv_session *ss, int limit, uint32_t now_ms) {
    if (limit < 512) limit = 512;
    if (limit > 4096) limit = 4096;
    uint32_t sec = now_ms / 1000;
    int idx = (int)(sec % 30);
    if (ss->dgram_edns_win[idx].sec != sec ||
        limit < ss->dgram_edns_win[idx].limit) {
        ss->dgram_edns_win[idx].sec = sec;
        ss->dgram_edns_win[idx].limit = limit;
    }
    if (!ss->dgram_edns_min || limit < ss->dgram_edns_min)
        ss->dgram_edns_min = limit;
    if (limit > ss->dgram_edns_max) ss->dgram_edns_max = limit;
    int mn = limit;
    for (int i = 0; i < 30; i++) {
        int l = ss->dgram_edns_win[i].limit;
        if (l && (int32_t)(sec - ss->dgram_edns_win[i].sec) < 30 &&
            l < mn)
            mn = l;
    }
    ss->dgram_edns_win_min = mn;
    return mn;
}
/* Kembalikan fragmen yang dilewati send_record (tidak muat, tapi
 * fragmen lebih kecil di belakangnya dikemas duluan) ke kepala
 * antrean dengan urutan asal: yang paling awal jadi stash (dengan
 * stempel asalnya bila ada), sisanya node di depan antrean.
 * Tanpa ini stash besar jadi head-of-line blocking: balasan kecil
 * di belakangnya ikut tertunda padahal muat. */
static void dgram_queue_requeue_front(dnstt_server *sv, const uint8_t cid[8],
                                      uint8_t **pkts, size_t *lens,
                                      uint32_t *stash_mss, int n) {
    if (n <= 0) return;
    pthread_mutex_lock(&sv->dg_mu);
    dgram_queue *q = dgram_queue_for(sv, cid, 1);
    int first = 0;
    if (q && !q->stash) {
        q->stash = pkts[0]; q->stash_len = lens[0];
        q->stash_ms = stash_mss[0] ? stash_mss[0] : dnstt_now_ms();
        first = 1;
    }
    /* Sisa (atau semua bila stash terisi): sisipkan di depan,
     * urutan asal dipertahankan (jalan mundur). Node yang gagal
     * malloc = fragmen dibuang (datagram tanpa kirim-ulang). */
    for (int i = n - 1; i >= first; i--) {
        dgram_node *node = q ? malloc(sizeof *node) : NULL;
        if (!node) { free(pkts[i]); continue; }
        node->data = pkts[i]; node->len = lens[i];
        node->queued_ms = stash_mss[i] ? stash_mss[i] : dnstt_now_ms();
        node->next = q->head; q->head = node;
        if (!q->tail) q->tail = node;
        q->count++;
    }
    pthread_mutex_unlock(&sv->dg_mu);
}
/* Tambah penghitung downstream sesi CID ini (send thread hanya
 * memegang CID dari record, bukan pointer sesi). Sesi sudah mati =
 * tidak ada yang dihitung, bukan error. */
static void dgram_down_count(dnstt_server *sv, const uint8_t cid[8],
                             uint64_t to_client, uint64_t dropped) {
    if (!to_client && !dropped) return;
    pthread_mutex_lock(&sv->tab_mu);
    for (srv_session *ss = sv->sessions; ss; ss = ss->next) {
        if (memcmp(ss->cid, cid, 8) == 0 && ss->dgram_ready) {
            if (to_client)
                __atomic_add_fetch(&ss->dgram_down_to_client, to_client, __ATOMIC_RELAXED);
            if (dropped)
                __atomic_add_fetch(&ss->dgram_down_dropped, dropped, __ATOMIC_RELAXED);
            break;
        }
    }
    pthread_mutex_unlock(&sv->tab_mu);
}

/* Bebaskan antrean downstream KCP + datagram CID ini BESERTA struct
 * antreannya (dulu antrean per-CID hidup sampai server mati — bocor
 * pelan tiap CID baru, dan sisa paket zombie mencuri slot sesi hidup
 * berikutnya). Hanya bila TIDAK ada sesi lain CID yang sama masih di
 * tabel: antrean dipakai bersama per CID, membuangnya di bawah sesi
 * saudara yang hidup akan membuang paket downstream-nya (KCP memang
 * kirim ulang, tapi jangan ganggu sesi sah). Panggil dari
 * session_trampoline sesudah ks dibebaskan (tidak ada lagi output KCP
 * dari sesi ini). Urutan kunci tab_mu -> dq_mu/dg_mu sama seperti
 * jalur input (tab_mu -> ks->mu -> dq_mu); tidak ada jalur dq/dg ->
 * tab, jadi tidak ada inversi. Sesi baru CID sama yang lahir sesudah
 * purge membuat antrean baru sendiri lewat queue_for(create=1). */
static void purge_queues_if_last(dnstt_server *sv, const uint8_t cid[8]) {
    pthread_mutex_lock(&sv->tab_mu);
    for (srv_session *s2 = sv->sessions; s2; s2 = s2->next)
        if (memcmp(s2->cid, cid, 8) == 0) { pthread_mutex_unlock(&sv->tab_mu); return; }
    pthread_mutex_lock(&sv->dq_mu);
    cid_queue **qp = &sv->queues;
    while (*qp && memcmp((*qp)->cid, cid, 8) != 0) qp = &(*qp)->next;
    if (*qp) {
        cid_queue *q = *qp; *qp = q->next;
        while (q->head) { pkt_node *n = q->head; q->head = n->next; free(n->data); free(n); }
        free(q->stash); free(q);
    }
    pthread_mutex_unlock(&sv->dq_mu);
    pthread_mutex_lock(&sv->dg_mu);
    dgram_queue **dp = &sv->dgram_queues;
    while (*dp && memcmp((*dp)->cid, cid, 8) != 0) dp = &(*dp)->next;
    if (*dp) {
        dgram_queue *q = *dp; *dp = q->next;
        while (q->head) { dgram_node *n = q->head; q->head = n->next; free(n->data); free(n); }
        free(q->stash); free(q);
    }
    pthread_mutex_unlock(&sv->dg_mu);
    pthread_mutex_unlock(&sv->tab_mu);
}

/* ---------- relay stream <-> upstream ---------- */
typedef struct relay { dnstt_enet_stream *st; int fd; stream_stats *stats; } relay;
static void *up_to_stream(void *arg) {
    relay *r = arg;
    /* Unit read 2 KB, bukan 16 KB: counter down baru ditambah
     * sesudah SATU read selesai diantrekan penuh, jadi read 16 KB
     * yang ter-brake di tengah terbaca "downstream tidak
     * digenerate" di jurnal (lapangan PR32 down total 2157 B
     * padahal chunk partial sudah masuk ENet) dan satu writer
     * memegang flight besar all-or-nothing melawan 20 writer
     * lain. 2 KB = ~4 chunk HTTPS, log jujur per unit kecil. */
    uint8_t buf[2048];
    for (;;) {
        ssize_t n = read(r->fd, buf, sizeof buf);
        if (n <= 0) {
            if (n < 0) srv_log("stream %u up_to_stream read errno=%d", dnstt_enet_stream_id(r->st), errno);
            break;
        }
        int wrc = dnstt_enet_write(r->st, buf, (size_t)n); if (wrc != 0) {
            srv_log("stream %u up_to_stream enet_write gagal kode=%d", dnstt_enet_stream_id(r->st), wrc);
            break;
        }
        /* smux_write mengembalikan 0 bila SEMUA byte sudah diantrekan
         * (bukan "sudah sampai di kabel" — thread penulis sesi yang
         * mengirim antrean ke transport). */
        if (r->stats) __atomic_add_fetch(&r->stats->down, (uint64_t)n, __ATOMIC_RELAXED);
    }
    dnstt_enet_close_stream(r->st);
    dnstt_enet_stream_release(r->st);
    return NULL;
}
static void handle_stream(dnstt_server *sv, dnstt_enet_stream *st, uint32_t conv, stream_stats *stats,
                          const uint8_t *preface, size_t preface_len) {
    /* preface = byte yang sudah dibaca saat mengintip penanda relay
     * (stream pertama sesi): bila ternyata stream TCP, byte ini harus
     * diteruskan ke upstream DULU sebelum loop relay — membuangnya =
     * merusak awal aliran (mis. "SSH-..." jadi "SH-..."). */
    /* Log diagnosa: "begin stream" di accept loop hanya membuktikan
     * stream diterima — dua baris ini membuktikan dial upstream
     * benar-benar dicoba dan berhasil, supaya tes berikutnya tidak
     * perlu menebak apakah stream macet di dial atau di aliran data. */
    /* Log per stream dipangkas (audit 2026-12-12, 122rb baris/24jam):
     * "mulai/dial/terhubung/begin/end" per stream dihapus; yang tersisa
     * kegagalan dial di bawah + satu baris "selesai" berisi total byte
     * di run_stream. Tanpa alamat tujuan di log. */
    /* pisah upstream host:port */
    char host[200], port[32];
    const char *colon = strrchr(sv->upstream, ':');
    if (!colon) { dnstt_enet_close_stream(st); return; }
    snprintf(host, sizeof host, "%.*s", (int)(colon - sv->upstream), sv->upstream);
    snprintf(port, sizeof port, "%s", colon + 1);
    struct addrinfo hints = {0}, *res = NULL;
    hints.ai_family = AF_INET; hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &res) != 0 || !res) {
        srv_log("stream %08x:%u connect upstream: resolve gagal", conv, dnstt_enet_stream_id(st));
        dnstt_enet_close_stream(st); return;
    }
    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0 || connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
        srv_log("stream %08x:%u connect upstream: %s", conv, dnstt_enet_stream_id(st), strerror(errno));
        if (fd >= 0) close(fd);
        freeaddrinfo(res);
        dnstt_enet_close_stream(st); return;
    }
    freeaddrinfo(res);
    {   /* Keepalive TCP ke upstream: peer mati diam-diam terdeteksi
         * kernel (~2 menit) sehingga pompa/join tidak menggantung
         * selamanya; sesi idle sah tidak diputus timeout aplikasi. */
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof one);
    }
    /* relay di heap: versi lama memakai variabel stack yang dibaca thread
     * lain, dan mem-join `t` walau pthread_create bisa gagal (UB). */
    relay *r = malloc(sizeof *r);
    if (!r) { close(fd); dnstt_enet_close_stream(st); return; }
    r->st = dnstt_enet_stream_retain(st); r->fd = fd; r->stats = stats;
    pthread_t t;
    if (pthread_create(&t, NULL, up_to_stream, r) != 0) {
        dnstt_enet_stream_release(r->st);
        free(r);
        close(fd);
        dnstt_enet_close_stream(st);
        return;
    }
    /* Byte intipan (bila ada) diteruskan dulu, baru aliran biasa. */
    if (preface_len > 0) {
        size_t off = 0;
        while (off < preface_len) {
            ssize_t w = write(fd, preface + off, preface_len - off);
            if (w <= 0) goto done;
            off += (size_t)w;
        }
        if (stats) __atomic_add_fetch(&stats->up, (uint64_t)preface_len, __ATOMIC_RELAXED);
    }
    uint8_t buf[16384];
    for (;;) {
        long n = dnstt_enet_read_some(st, buf, sizeof buf);
        if (n <= 0) break;
        size_t off = 0;
        while (off < (size_t)n) { ssize_t w = write(fd, buf + off, (size_t)n - off); if (w <= 0) goto done; off += (size_t)w; }
        /* Semua n byte sudah tertulis ke upstream (off == n). */
        if (stats) __atomic_add_fetch(&stats->up, (uint64_t)n, __ATOMIC_RELAXED);
    }
done:
    shutdown(fd, SHUT_WR);
    pthread_join(t, NULL);
    close(fd);
    free(r);
}

/* ---------- thread sesi: KCP -> PSK -> enet -> accept ---------- */

static void session_kill(dnstt_server *sv, srv_session *ss) {
    pthread_mutex_lock(&sv->tab_mu);
    if (ss->in_table) {
        srv_session **pp = &sv->sessions;
        while (*pp && *pp != ss) pp = &(*pp)->next;
        if (*pp) *pp = ss->next;
        ss->in_table = 0;
    }
    ss->dying = 1;
    /* Bangunkan juga thread penerima balasan datagram (bila sudah dibuat
     * malas): recv-nya kembali -1 lalu thread keluar dan jobs--.
     * close() idempotent, jadi memanggil session_kill dua kali aman. */
    if (ss->dgram_tp) ss->dgram_tp->close(ss->dgram_tp->ctx);
    pthread_mutex_unlock(&sv->tab_mu);
    /* HANYA bangunkan pembaca — JANGAN bebaskan ks di sini. Dulu
     * session_kill langsung memanggil dnstt_kcp_stream_free, padahal
     * pemanggilnya bisa reaper (thread lain) sementara thread sesi
     * masih berada di tengah handshake PSK (ks_read) atau pompa
     * enet masih membaca lewat PSK — membebaskan ks di bawah
     * mereka = use-after-free (crash SIGSEGV). Yang membebaskan ks
     * adalah thread sesi sendiri di akhir session_trampoline,
     * setelah ia keluar dari handshake/accept dan pompa enet sudah
     * di-join. Memanggil session_kill dua kali aman (idempotent). */
    dnstt_enet_kill(ss->ks);
}

/* ---------- relay UDP v2: klasifikasi stream pertama ---------- */
/* Penanda stream relay: stream PERTAMA yang dibuka client dalam satu
 * sesi enet (kontrak: engine membuka stream relay segera sesudah
 * handshake, SEBELUM listener TCP lokal menerima koneksi apa pun).
 * Stream pertama itu diawali magic 5 byte "EMBU\x01".
 *
 * Kenapa bukan magic di SEMUA stream: stream TCP biasa (SSH, SOCKS5)
 * juga bisa diawali byte apa saja — mengintip tiap stream menambah
 * latensi dial + risiko salah sangka. Kenapa bukan "stream pertama
 * = relay" mentah-mentah: client v1 (tanpa relay) membuka stream TCP
 * sebagai stream pertama, dan itu HARUS tetap jalan — jadi stream
 * pertama DIINTIP magic-nya: cocok -> relay, tidak cocok -> TCP
 * dengan byte intipan diteruskan ke upstream (tidak ada byte hilang).
 * Timeout intip 1000 ms: client yang bicara dulu (SSH/SOCKS5/magic)
 * mengirim dalam hitungan ms; protokol yang server-nya bicara dulu
 * (client diam menunggu banner) tetap didial setelah 1 detik.
 * Harga: dial stream TCP pertama sesi tertunda sampai byte pertama
 * datang (SSH/SOCKS5: langsung) atau 1 detik (server-bicara-dulu).
 * Stream kedua dst. TIDAK diintip — langsung TCP, tanpa penundaan. */
#define FIRST_STREAM_PEEK_MS 1000
static int classify_first_stream(dnstt_enet_stream *st, uint8_t *preface, size_t *preface_len) {
    size_t got = 0;
    while (got < DNSTT_UDP_RELAY_MAGIC_LEN) {
        long r = dnstt_enet_read_some_timeout(st, preface + got,
                                              DNSTT_UDP_RELAY_MAGIC_LEN - got,
                                              FIRST_STREAM_PEEK_MS);
        if (r > 0) { got += (size_t)r; continue; }
        break;   /* 0 = FIN, -1 = error, -2 = timeout: bukan relay */
    }
    *preface_len = got;
    if (got == DNSTT_UDP_RELAY_MAGIC_LEN
        && dnstt_udp_relay_magic_is(preface, got)) return 1;
    return 0;
}

static void handle_stream_udp(dnstt_server *sv, srv_session *ss,
                              dnstt_enet_stream *st, stream_stats *stats) {
    srv_log("stream %u relay UDP mulai", dnstt_enet_stream_id(st));
    dnstt_udp_transport *tp = sv->udp_factory
        ? sv->udp_factory(sv->udp_factory_ctx)
        : dnstt_udp_socket_transport_new();
    if (!tp) {
        srv_log("stream %u relay UDP: gagal buat transport", dnstt_enet_stream_id(st));
        dnstt_enet_close_stream(st);
        return;
    }
    /* Bucket egress sesi yang sama dengan jalur datagram. */
    dnstt_udp_relay_serve_rate(st, tp,
                               stats ? &stats->up : NULL,
                               stats ? &stats->down : NULL,
                               &ss->egress_rate);
    dnstt_udp_transport_destroy(tp);
    dnstt_enet_close_stream(st);
    srv_log("stream %u relay UDP selesai", dnstt_enet_stream_id(st));
}

/* ---------- jalur datagram murni v2: penerima balasan UDP ----------
 * Satu thread per sesi (dibuat malas saat query datagram pertama):
 * recv balasan dari soket transport -> pecah jadi fragmen-fragmen
 * (potongan <= budget fragmen sesi: kapasitas mode+EDNS aktual,
 * diplafon 512 byte) -> enkripsi tiap
 * fragmen (cipher down, hanya thread ini yang memakainya) -> enqueue
 * SEMUA fragmen sekaligus ke antrean downstream CID itu, tanpa jeda
 * antar fragmen (fragmen satu datagram mengalir serentak, bukan
 * satu-per-satu tunggu giliran). Thread ini dihitung sebagai job sesi
 * (jobs++/--), jadi session_trampoline menunggu ia keluar sebelum
 * membebaskan sesi; session_kill membangunkan recv-nya lewat
 * transport close. Balasan dari peer yang tidak dikenal (tidak ada di
 * peta peer) dibuang — balasan tak diminta. */
struct dgram_rx { dnstt_server *sv; srv_session *ss; };
static void *dgram_recv_main(void *arg) {
    struct dgram_rx *rx = arg;
    dnstt_server *sv = rx->sv; srv_session *ss = rx->ss;
    free(rx);
    uint8_t *buf = malloc(DNSTT_DGRAM_MAX_PLAINTEXT);
    uint8_t *frag = malloc(DNSTT_DGRAM_HDR_LEN + DNSTT_DGRAM_MAX_PLAINTEXT + DNSTT_DGRAM_TAG_LEN);
    if (!buf || !frag) { free(buf); free(frag); goto done; }
    for (;;) {
        uint8_t src_ip[4]; uint16_t src_port = 0; size_t n = 0;
        int rc = ss->dgram_tp->recv(ss->dgram_tp->ctx, src_ip, &src_port,
                                    buf, DNSTT_DGRAM_MAX_PLAINTEXT, &n, 200);
        if (rc < 0) break;    /* transport ditutup / error: berhenti */
        if (rc == 0) {        /* timeout: sweep peta peer berkala */
            pthread_mutex_lock(&ss->dgram_mu);
            dnstt_dgram_peer_map_sweep(&ss->dgram_peers, dnstt_now_ms());
            pthread_mutex_unlock(&ss->dgram_mu);
            continue;
        }
        __atomic_add_fetch(&ss->dgram_down_rx, 1, __ATOMIC_RELAXED);
        /* Cari app_port balasan ini di peta peer (cocok ip+port; bila
         * beberapa app_port mengirim ke tujuan sama, yang last_seen
         * terbaru yang menang — sama seperti relay lama) + budget
         * fragmen sesi (mode+EDNS query datagram terakhir). */
        uint16_t app_port = 0; int found = 0; size_t max_plain = 0;
        pthread_mutex_lock(&ss->dgram_mu);
        max_plain = ss->dgram_down_plain;
        uint32_t best = 0;
        for (int i = 0; i < DNSTT_DGRAM_PEER_MAP_SIZE; i++) {
            dnstt_dgram_peer_entry *e = &ss->dgram_peers.e[i];
            if (e->used && memcmp(e->ip, src_ip, 4) == 0 && e->port == src_port) {
                if (!found || e->last_seen_ms >= best) { best = e->last_seen_ms; app_port = e->app_port; found = 1; }
            }
        }
        dnstt_dgram_peer_map_sweep(&ss->dgram_peers, dnstt_now_ms());
        pthread_mutex_unlock(&ss->dgram_mu);
        if (!found) {
            /* Balasan tak diminta / IP-port sumber tidak cocok peta
             * peer: buang, tapi DIHITUNG (dulu diam-diam — balasan
             * TURN dari IP anycast berbeda tidak meninggalkan jejak).
             * Pelonggaran pencocokan peer sengaja TIDAK dikerjakan
             * sebelum counter ini membuktikannya di lapangan. */
            __atomic_add_fetch(&ss->dgram_down_unknown, 1, __ATOMIC_RELAXED);
            continue;
        }
        if (max_plain == 0) {
            __atomic_add_fetch(&ss->dgram_down_dropped, 1, __ATOMIC_RELAXED);
            continue;   /* mode tidak bisa bawa datagram */
        }
        size_t total = (n + max_plain - 1) / max_plain;
        if (total == 0) total = 1;      /* datagram kosong = 1 fragmen */
        if (total > DNSTT_DGRAM_MAX_FRAGS) {
            __atomic_add_fetch(&ss->dgram_down_dropped, 1, __ATOMIC_RELAXED);
            continue;   /* kebesaran: buang utuh */
        }
        /* Admission all-or-nothing + purge basi (audit 2026-12-16):
         * fragmen basi >1 dtk di kepala dibuang dulu (jangan
         * tail-drop fragmen segar di belakang yang sudah mati),
         * lalu balasan hanya diantrekan bila SEMUA fragmennya
         * muat — antrean penuh di tengah balasan = fragmen kepala
         * terkirim tapi tidak pernah bisa reassembly (buang
         * budget murni). Cermin aturan burst client. */
        {
            uint32_t now_ms = dnstt_now_ms();
            pthread_mutex_lock(&sv->dg_mu);
            dgram_queue *dq = dgram_queue_for(sv, ss->cid, 1);
            int depth = 0;
            if (dq) {
                while (dq->head && dq->head->queued_ms &&
                       (uint32_t)(now_ms - dq->head->queued_ms) > 1000) {
                    dgram_node *dead = dq->head;
                    dq->head = dead->next;
                    if (!dq->head) dq->tail = NULL;
                    dq->count--;
                    free(dead->data); free(dead);
                    __atomic_add_fetch(&ss->dgram_down_dropped, 1, __ATOMIC_RELAXED);
                }
                depth = dq->count + (dq->stash ? 1 : 0);
                /* Fairness per-peer: satu flow QUIC maks separuh
                 * antrean (32 fragmen); peer DNS/STUN lain selalu
                 * kebagian slot. Kunci peer plaintext di header
                 * fragmen [10,18): ip+port+app_port. */
                int peer_depth = 0;
                for (dgram_node *nd = dq->head; nd; nd = nd->next) {
                    if (nd->len >= 18 &&
                        memcmp(nd->data + 10, src_ip, 4) == 0 &&
                        nd->data[14] == (uint8_t)(src_port >> 8) &&
                        nd->data[15] == (uint8_t)src_port &&
                        nd->data[16] == (uint8_t)(app_port >> 8) &&
                        nd->data[17] == (uint8_t)app_port)
                        peer_depth++;
                }
                if (peer_depth + (int)total > DGRAM_QUEUE_MAX / 2)
                    depth = DGRAM_QUEUE_MAX; /* paksa drop utuh di bawah */
            }
            pthread_mutex_unlock(&sv->dg_mu);
            if (depth + (int)total > DGRAM_QUEUE_MAX) {
                __atomic_add_fetch(&ss->dgram_qfull, total, __ATOMIC_RELAXED);
                continue;   /* buang balasan utuh */
            }
        }
        uint32_t did = __atomic_add_fetch(&ss->dgram_next_id, 1, __ATOMIC_RELAXED) - 1;
        /* Cipher down bisa diganti hs_key_cb saat re-key: pegang
         * cipher_mu selama enkripsi supaya tidak use-after-free. */
        pthread_mutex_lock(&ss->dgram_cipher_mu);
        for (size_t idx = 0; idx < total; idx++) {
            size_t off = idx * max_plain;
            size_t chunk = n - off > max_plain ? max_plain : n - off;
            long flen = dnstt_dgram_encrypt(ss->dgram_down, did, (uint8_t)idx, (uint8_t)total,
                                            src_ip, src_port, app_port,
                                            buf + off, chunk, frag,
                                            DNSTT_DGRAM_HDR_LEN + DNSTT_DGRAM_MAX_PLAINTEXT + DNSTT_DGRAM_TAG_LEN);
            if (flen < 0) break;   /* tak mungkin (ukuran sudah diperiksa) */
            int qrc = dgram_queue_push(sv, ss->cid, frag, (size_t)flen);
            if (qrc == 0)
                __atomic_add_fetch(&ss->dgram_down_queued, 1, __ATOMIC_RELAXED);
            else if (qrc == 1)
                __atomic_add_fetch(&ss->dgram_qfull, 1, __ATOMIC_RELAXED); /* antrean penuh: buang, dihitung */
            else
                __atomic_add_fetch(&ss->dgram_down_dropped, 1, __ATOMIC_RELAXED);
        }
        pthread_mutex_unlock(&ss->dgram_cipher_mu);
    }
    free(buf);
    free(frag);
done:
    pthread_mutex_lock(&sv->tab_mu);
    ss->jobs--;
    pthread_mutex_unlock(&sv->tab_mu);
    return NULL;
}

/* Buat (malas) state datagram per sesi: soket transport UDP, thread
 * penerima balasan, peta peer, reassembler. Panggil dengan tab_mu
 * terkunci dan ss->dgram_ready == 1. Return 0 ok, -1 bila gagal
 * (fail-closed: query dijawab kosong, TCP tetap jalan). */
static int dgram_ensure(dnstt_server *sv, srv_session *ss) {
    if (ss->dgram_tp) return 0;
    dnstt_udp_transport *tp = sv->udp_factory
        ? sv->udp_factory(sv->udp_factory_ctx)
        : dnstt_udp_socket_transport_new();
    if (!tp) return -1;
    if (!ss->dgram_reasm) {
        ss->dgram_reasm = dnstt_dgram_reasm_new();
        if (!ss->dgram_reasm) { dnstt_udp_transport_destroy(tp); return -1; }
    }
    dnstt_dgram_peer_map_init(&ss->dgram_peers);
    ss->dgram_tp = tp;
    /* jobs++ SEBELUM pthread_create (pola stream): thread yang langsung
     * keluar tidak boleh membuat jobs negatif. */
    ss->jobs++;
    struct dgram_rx *rx = malloc(sizeof *rx);
    if (!rx) { ss->jobs--; dnstt_udp_transport_destroy(tp); ss->dgram_tp = NULL; return -1; }
    rx->sv = sv; rx->ss = ss;
    pthread_t th;
    if (pthread_create(&th, NULL, dgram_recv_main, rx) != 0) {
        free(rx);
        ss->jobs--;
        dnstt_udp_transport_destroy(tp); ss->dgram_tp = NULL;
        return -1;
    }
    pthread_detach(th);
    /* Satu baris per sesi, saat state datagram pertama dibuat — bukti
     * kueri .d0. pertama untuk CID ini sudah sampai ke server. */
    srv_log("datagram sesi %08x: state dibuat (kueri .d0. pertama)", ss->conv);
    return 0;
}

/* Tangani satu query datagram (qi.is_dgram): JANGAN PERNAH memberi makan
 * byte fragmen ke KCP. Lookup sesi HANYA lewat CID (conv tidak ada di
 * query datagram); bila sesi tidak ada / belum ready -> jawab kosong
 * (record tetap diantrekan, send_record menjawab kosong). Panggil dari
 * dnstt_server_input, tanpa kunci (mengunci tab_mu sendiri). */
/* Mode efektif satu query. Mode tetap server selalu menang.
 * Auto: petakan QTYPE; marker "l0" memilih varian CAA/URI
 * base32 lama, tanpa marker bentuk raw baru. Return 0 bila
 * QTYPE auto tidak dikenal. */
static int server_effective_mode(dnstt_server *sv, const dnstt_query_info *qi,
                                 dnstt_mode *out) {
    if (sv->mode != DNSTT_MODE_AUTO) {
        *out = sv->mode;
        return 1;
    }
    if (dnstt_mode_from_qtype(qi->qtype, out) != 0) return 0;
    if (qi->legacy_text && *out == DNSTT_MODE_CAA) *out = DNSTT_MODE_CAA_B32;
    if (qi->legacy_text && *out == DNSTT_MODE_URI) *out = DNSTT_MODE_URI_B32;
    return 1;
}

static void dgram_handle_input(dnstt_server *sv, record *rec) {
    uint32_t now = dnstt_now_ms();
    /* Mode+EDNS+budget query ini dihitung SEBELUM tab_mu (kapasitas
     * bisa binary-search pada pasangan mode/limit pertama). */
    dnstt_mode qmode = DNSTT_MODE_TXT;
    int qmode_known = server_effective_mode(sv, &rec->qi, &qmode);
    int qlimit = rec->qi.requester_payload < 4096
               ? rec->qi.requester_payload : 4096;
    pthread_mutex_lock(&sv->tab_mu);
    srv_session *ss = NULL;
    for (srv_session *s2 = sv->sessions; s2; s2 = s2->next)
        if (memcmp(s2->cid, rec->cid, 8) == 0 && s2->dgram_ready) { ss = s2; break; }
    if (!ss) { pthread_mutex_unlock(&sv->tab_mu); return; }
    /* Duplikat qtype A resolver di jalur DATAGRAM (lapangan
     * 2026-12-16 pasca PR #23: stash cost 245 > budget 207 mode 1,
     * antrean downstream 235 fragmen, terkirim cuma 96): query
     * datagram AAAA juga digandakan jadi A. Jalur ENet sudah
     * dijaga PR #23, jalur ini belum: duplikat A diproses, budget
     * fragmen jatuh ke mode A, dan fragmen downstream dikemas ke
     * respons A yang diabaikan klien AAAA — fragmen terkonsumsi
     * ke kehampaan, antrean macet, ping bengkak. Jawab NODATA
     * kosong, jangan proses payload, jangan sentuh budget/antrean.
     * Klien A asli: sesinya mode A, tidak kena guard ini. */
    if (qmode_known && qmode == DNSTT_MODE_A &&
        ss->mode != DNSTT_MODE_A) {
        rec->nodata = 1;
        pthread_mutex_unlock(&sv->tab_mu);
        return;
    }
    ss->last_seen_ms = now;
    ss->dgram_q++;  /* satu kueri .d0. (record) masuk untuk sesi ini */
    /* Budget fragmen downstream mengikuti EDNS MINIMUM jendela
     * geser 30 dtk sesi ini (clamp resolver sebagian query),
     * diplafon plaintext 512: pada clamp 1024 mode AAAA budget
     * respons 390 -> plaintext maks 353, balasan 300 byte tetap
     * SATU fragmen dan muat di respons clamp maupun 1232.
     * Hitung ulang hanya bila mode/minimum berubah (kapasitas
     * dari cache; pasangan mode+limit baru dihitung sekali). */
    {
        if (!qmode_known) qmode = ss->mode;
        int win_min = dgram_edns_observe(ss, qlimit, now);
        pthread_mutex_lock(&ss->dgram_mu);
        if (qmode != ss->dgram_mode || win_min != ss->dgram_plain_limit) {
            ss->dgram_mode = qmode;
            ss->dgram_limit = qlimit;
            ss->dgram_plain_limit = win_min;
            /* down_limit menerapkan clamp A/AAAA 1400 yang sama
             * dengan send_record (fragmen 1472 cost 222 tidak
             * muat budget 207, log lapangan 2026-12-16). */
            ss->dgram_down_plain =
                dnstt_dgram_max_plaintext_down_limit(qmode, win_min);
        }
        pthread_mutex_unlock(&ss->dgram_mu);
    }
    /* State datagram dibuat malas di sini (query pertama untuk CID ini):
     * tanpa ini tidak ada soket/thread/reassembler — datagram pertama
     * tetap diproses langsung, tanpa round-trip setup tambahan. */
    if (dgram_ensure(sv, ss) != 0) { pthread_mutex_unlock(&sv->tab_mu); return; }
    /* Lepaskan tab_mu untuk loop payload: dekripsi/reassembly/
     * kirim UDP satu sesi tidak boleh menahan query sesi lain
     * (jitter antar-sesi). jobs++ menahan pembebasan sesi selama
     * kita memproses; peer map/reassembler dilindungi dgram_mu
     * sesi ini, cipher dilindungi dgram_cipher_mu. */
    ss->jobs++;
    pthread_mutex_unlock(&sv->tab_mu);
    pthread_mutex_lock(&ss->dgram_mu);
    /* Buang reassembly tak lengkap yang berumur > 5 dtk (expire bersih,
     * tanpa macet — lihat tes reassembly 1350 byte). */
    dnstt_dgram_reasm_sweep(ss->dgram_reasm, now);
    /* Jalan payload: CID(8) + padding + [len, fragmen]* — cermin loop
     * paket KCP, tapi tiap unit adalah SATU fragmen datagram (bukan
     * paket KCP). Bila payload berisi lebih dari satu fragmen, proses
     * semuanya berurutan. */
    size_t p = 8;
    uint8_t plain[DNSTT_DGRAM_MAX_PLAINTEXT];
    uint8_t dg[DNSTT_DGRAM_MAX_PLAINTEXT];
    while (p < rec->qi.payload_len) {
        uint8_t b = rec->qi.payload[p++];
        if (b >= 224) { p += b - 224; continue; }
        if (p + b > rec->qi.payload_len) break;
        const uint8_t *frag = rec->qi.payload + p; size_t flen = b; p += b;
        if (flen < DNSTT_DGRAM_HDR_LEN + DNSTT_DGRAM_TAG_LEN) continue;
        uint32_t did = 0; uint8_t fi = 0, ft = 0;
        uint8_t pip[4] = {0, 0, 0, 0}; uint16_t pp = 0, ap = 0;
        pthread_mutex_lock(&ss->dgram_cipher_mu);
        long plen = ss->dgram_up
            ? dnstt_dgram_decrypt(ss->dgram_up, frag, flen, &did, &fi, &ft,
                                  pip, &pp, &ap, plain, sizeof plain)
            : -1;
        pthread_mutex_unlock(&ss->dgram_cipher_mu);
        if (plen < 0) continue;   /* tag salah: buang diam-diam */
        if (ft == 0) continue;    /* poll: tidak masuk reassembly */
        /* Rate-limit fragmen terdekripsi per sesi: banjir fragmen
         * yang tidak pernah lengkap tetap terpotong di sini,
         * sebelum reassembler. Poll tidak dihitung. */
        if (!dnstt_udp_rate_allow(&ss->frag_rate, 0, now)) continue;
        __atomic_add_fetch(&ss->dgram_frag, 1, __ATOMIC_RELAXED);
        uint8_t oip[4]; uint16_t opp = 0, oap = 0; size_t olen = 0;
        int rc = dnstt_dgram_reasm_feed(ss->dgram_reasm, did, fi, ft, pip, pp, ap,
                                        plain, (size_t)plen, now,
                                        dg, sizeof dg, oip, &opp, &oap, &olen);
        if (rc != 1) continue;    /* belum lengkap / dibuang */
        /* Laporan counter kelas khusus client (tujuan 0.0.0.0:0 +
         * magic numerik, lihat dnstt_dgram.h): catat ke log server
         * saja, jangan diteruskan, jangan buat entri peer. Hanya
         * datagram yang lolos dekripsi sesi PSK yang sampai sini. */
        if (opp == 0 && oip[0] == 0 && oip[1] == 0 && oip[2] == 0 &&
            oip[3] == 0 && olen == DNSTT_DGRAM_COUNTER_LEN &&
            dg[0] == DNSTT_DGRAM_COUNTER_MAGIC0 &&
            dg[1] == DNSTT_DGRAM_COUNTER_MAGIC1 &&
            dg[2] == DNSTT_DGRAM_COUNTER_MAGIC2 &&
            dg[3] == DNSTT_DGRAM_COUNTER_MAGIC3) {
            uint64_t v[3];
            for (int i = 0; i < 3; i++) {
                v[i] = 0;
                for (int j = 0; j < 8; j++)
                    v[i] = (v[i] << 8) | dg[4 + i * 8 + j];
            }
            srv_log("counter kelas-1 sesi %08x: terima %llu gugur-burst %llu belum-siap %llu",
                    ss->conv, (unsigned long long)v[0],
                    (unsigned long long)v[1], (unsigned long long)v[2]);
            continue;
        }
        /* Keamanan egress (tahap 2): tujuan bukan unicast publik
         * / port 0 dibuang + dihitung, TIDAK dibuatkan entri peer
         * dan TIDAK memakan token rate. Laporan counter kelas
         * khusus 0.0.0.0:0 sudah dicegat di atas sebelum cek ini.
         * Sesudah itu token bucket sesi (datagram utuh + byte,
         * bersama jalur relay). */
        if (dnstt_udp_dst_blocked(oip, opp)) {
            dnstt_udp_rate_blocked_inc(&ss->egress_rate);
            continue;
        }
        if (!dnstt_udp_rate_allow(&ss->egress_rate, olen, now))
            continue;
        /* Lengkap: kirim datagram utuh via transport UDP + catat peer
         * (balasan dari peer ini nanti dicari app_port-nya di sini). */
        struct sockaddr_in dst;
        memset(&dst, 0, sizeof dst);
        dst.sin_family = AF_INET;
        memcpy(&dst.sin_addr, oip, 4);
        dst.sin_port = htons(opp);
        dnstt_dgram_peer_map_put(&ss->dgram_peers, oip, opp, oap, &dst, now);
        if (ss->dgram_tp) ss->dgram_tp->send(ss->dgram_tp->ctx, oip, opp, dg, olen);
        __atomic_add_fetch(&ss->dgram_sent, 1, __ATOMIC_RELAXED);
    }
    pthread_mutex_unlock(&ss->dgram_mu);
    pthread_mutex_lock(&sv->tab_mu);
    ss->jobs--;
    pthread_mutex_unlock(&sv->tab_mu);
}

struct session_start { dnstt_server *sv; srv_session *ss; };
struct stream_job { dnstt_server *sv; srv_session *ss; dnstt_enet_stream *st; uint32_t conv; int first; };
/* Satu stream penuh: daftarkan penghitung byte, relay ke upstream,
 * lalu catat total byte saat stream berakhir. Dipakai thread stream
 * (stream_trampoline) maupun thread sesi (bila pthread_create gagal):
 * jobs-- + cabut dari daftar dilakukan di sini, di kedua jalur. */
static void run_stream(struct stream_job *job) {
    uint32_t sid = dnstt_enet_stream_id(job->st);
    stream_stats *stats = calloc(1, sizeof *stats);
    if (stats) {
        stats->conv = job->conv; stats->sid = sid;
        pthread_mutex_lock(&job->sv->tab_mu);
        stats->next = job->ss->streams;
        job->ss->streams = stats;
        pthread_mutex_unlock(&job->sv->tab_mu);
    }
    if (job->first) {
        /* Stream pertama sesi: intip magic relay UDP. Cocok -> pompa
         * relay; tidak cocok -> TCP biasa (byte intipan diteruskan). */
        uint8_t preface[DNSTT_UDP_RELAY_MAGIC_LEN];
        size_t preface_len = 0;
        if (classify_first_stream(job->st, preface, &preface_len))
            handle_stream_udp(job->sv, job->ss, job->st, stats);
        else
            handle_stream(job->sv, job->st, job->conv, stats, preface, preface_len);
    } else {
        handle_stream(job->sv, job->st, job->conv, stats, NULL, 0);
    }
    dnstt_enet_stream_release(job->st);
    /* Relay sudah di-join di dalam handle_stream, jadi counter final. */
    uint64_t up = stats ? __atomic_load_n(&stats->up, __ATOMIC_RELAXED) : 0;
    uint64_t down = stats ? __atomic_load_n(&stats->down, __ATOMIC_RELAXED) : 0;
    srv_log("stream %08x:%u selesai: naik %llu B, turun %llu B",
            job->conv, sid, (unsigned long long)up, (unsigned long long)down);
    pthread_mutex_lock(&job->sv->tab_mu);
    if (stats) {
        stream_stats **pp = &job->ss->streams;
        while (*pp && *pp != stats) pp = &(*pp)->next;
        if (*pp) *pp = stats->next;
    }
    /* Sinyal selesai SEBELUM job dibebaskan: thread sesi menunggu hitungan
     * ini nol sebelum membebaskan sesi enet (yang memiliki stream ini). */
    job->ss->jobs--;
    pthread_mutex_unlock(&job->sv->tab_mu);
    free(stats);
}
static void *stream_trampoline(void *arg) {
    struct stream_job *job = arg;
    run_stream(job);
    free(job);
    return NULL;
}

struct hs_key_ctx { dnstt_server *sv; srv_session *ss; };
static void hs_key_cb(const uint8_t dk[32], void *ctx) {
    struct hs_key_ctx *c = ctx;
    dnstt_dgram_cipher *up = dnstt_dgram_cipher_new(dk, 0);
    dnstt_dgram_cipher *down = dnstt_dgram_cipher_new(dk, 1);
    if (!up || !down) {
        dnstt_dgram_cipher_free(up);
        dnstt_dgram_cipher_free(down);
        return;
    }
    pthread_mutex_lock(&c->sv->tab_mu);
    pthread_mutex_lock(&c->ss->dgram_cipher_mu);
    if (!c->ss->dgram_ready || memcmp(c->ss->dgram_key, dk, 32) != 0) {
        /* Kunci berubah = re-handshake (sesi lawan dibuat ulang):
         * cipher lama harus diganti, kalau tidak datagram .d0.
         * berkunci baru ditolak selamanya. */
        dnstt_dgram_cipher_free(c->ss->dgram_up);
        dnstt_dgram_cipher_free(c->ss->dgram_down);
        memcpy(c->ss->dgram_key, dk, 32);
        c->ss->dgram_up = up; c->ss->dgram_down = down; c->ss->dgram_ready = 1;
        c->ss->dgram_next_id = (uint32_t)(dnstt_now_ms() ^ (c->ss->conv * 2654435761u) ^ 0x9e3779b9u);
    } else {
        dnstt_dgram_cipher_free(up);
        dnstt_dgram_cipher_free(down);
    }
    pthread_mutex_unlock(&c->ss->dgram_cipher_mu);
    pthread_mutex_unlock(&c->sv->tab_mu);
}
/* "1.2.3.4:port" / "[v6]:port" / "?" dari alamat sumber hello. */
static void format_src(const srv_session *ss, char *out, size_t cap) {
    const struct sockaddr *sa = (const struct sockaddr *)ss->src_addr;
    char ip[INET6_ADDRSTRLEN] = "?";
    unsigned port = 0;
    if (ss->src_len >= sizeof(struct sockaddr_in) && sa->sa_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)sa;
        inet_ntop(AF_INET, &sin->sin_addr, ip, sizeof ip);
        port = ntohs(sin->sin_port);
        snprintf(out, cap, "%s:%u", ip, port);
    } else if (ss->src_len >= sizeof(struct sockaddr_in6) && sa->sa_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)sa;
        inet_ntop(AF_INET6, &sin6->sin6_addr, ip, sizeof ip);
        port = ntohs(sin6->sin6_port);
        snprintf(out, cap, "[%s]:%u", ip, port);
    } else {
        snprintf(out, cap, "?");
    }
}

static void *session_trampoline(void *arg) {
    struct session_start *st = arg;
    dnstt_server *sv = st->sv; srv_session *ss = st->ss;
    free(st);
    /* --- handshake PSK per paket + koneksi ENet --- */
    /* Mode ikut dicatat: tanpa ini log server tidak bisa
     * membedakan sesi AAAA dari MX/SRV (diagnosa lapangan
     * 2026-12-16: mode non-AAAA tidak meninggalkan jejak yang
     * bisa dikelompokkan). */
    {
        char src[INET6_ADDRSTRLEN + 16];
        format_src(ss, src, sizeof src);
        srv_log("begin session %08x mode=%s qtype=%u edns=%d src=%s",
                ss->conv, dnstt_mode_name(ss->mode),
                ss->hello_qtype, ss->hello_edns, src);
    }
    uint8_t dk[32];
    struct hs_key_ctx kctx = { sv, ss };
    int hs_ok = dnstt_enet_handshake_cb(ss->ks, sv->psk,
                                        dnstt_now_ms() + HANDSHAKE_TIMEOUT_MS, dk,
                                        hs_key_cb, &kctx) == 0;
    dnstt_enet_session *enet = NULL;
    if (hs_ok) {
        pthread_mutex_lock(&sv->tab_mu);
        ss->hs_done = 1;
        pthread_mutex_unlock(&sv->tab_mu);
        /* Cipher datagram sudah dipasang hs_key_cb begitu hello
         * diproses (sebelum koneksi ENet selesai). */
        enet = ss->ks;
    }
    memset(dk, 0, sizeof dk);
    if (!enet) {
        srv_log("session %08x mode=%s acceptStreams: handshake/enet gagal",
                ss->conv, dnstt_mode_name(ss->mode));
    } else {
        int first = 1;   /* stream pertama sesi = kandidat relay UDP */
        for (;;) {
            dnstt_enet_stream *stream = dnstt_enet_accept_stream(enet);
            if (!stream) break;
            struct stream_job *job = malloc(sizeof *job);
            if (!job) { dnstt_enet_close_stream(stream); continue; }
            job->sv = sv; job->ss = ss; job->st = stream; job->conv = ss->conv;
            job->first = first; first = 0;
            pthread_mutex_lock(&sv->tab_mu); ss->jobs++; pthread_mutex_unlock(&sv->tab_mu);
            pthread_t th;
            if (pthread_create(&th, NULL, stream_trampoline, job) == 0) pthread_detach(th);
            else {
                srv_log("stream %08x:%u pthread_create gagal, tangani di thread sesi", ss->conv, dnstt_enet_stream_id(stream));
                run_stream(job);   /* jobs-- + cabut stats dilakukan di dalam */
                free(job);
            }
        }
    }
    session_kill(sv, ss);
    /* Tunggu thread stream selesai TANPA batas waktu: mereka masih
     * memegang pointer stream milik sesi enet (relay + log "end
     * stream"). Membebaskan enet di bawah thread yang masih jalan =
     * use-after-free (crash). Dulu ada jalan pintas 2 detik — bila
     * thread stream belum selesai, sesi tetap dibebaskan di bawahnya.
     * Setelah kill, read stream gagal & upstream menerima EOF, jadi
     * thread stream selesai dengan sendirinya; menunggu tanpa batas
     * adalah yang benar (thread yang macet hanya menahan thread sesi
     * ini, bukan server). */
    for (;;) {
        pthread_mutex_lock(&sv->tab_mu);
        int j = ss->jobs;
        pthread_mutex_unlock(&sv->tab_mu);
        if (j <= 0) break;
        struct timespec ts = { 0, 5 * 1000 * 1000 };
        nanosleep(&ts, NULL);
    }
    /* Purge antrean downstream datagram CID ini + bebaskan state
     * datagram. Thread penerima sudah keluar (jobs==0 mencakupnya,
     * dan session_kill sudah menutup transport) — jadi aman membebaskan
     * cipher/reassembler/transport di sini. */
    /* Antrean KCP+datagram CID dibebaskan di purge_queues_if_last di
     * bawah (sesudah ks bebas), bukan di sini. */
    if (ss->dgram_tp) { dnstt_udp_transport_destroy(ss->dgram_tp); ss->dgram_tp = NULL; }
    if (ss->dgram_up) dnstt_dgram_cipher_free(ss->dgram_up);
    if (ss->dgram_down) dnstt_dgram_cipher_free(ss->dgram_down);
    if (ss->dgram_reasm) dnstt_dgram_reasm_free(ss->dgram_reasm);
    memset(ss->dgram_key, 0, sizeof ss->dgram_key);
    /* Baru SEKARANG bebaskan KCP: tidak ada lagi pembaca — thread sesi
     * sudah keluar dari handshake/accept, pompa enet sudah di-join
     * (di dalam session_free di atas), dan paket baru tidak bisa
     * masuk (sesi sudah dicabut dari tabel oleh session_kill).
     * Membebaskan ks lebih awal (dari reaper) adalah race C2. */
    if (!ss->ks_freed) { ss->ks_freed = 1; dnstt_enet_session_free(ss->ks); }
    purge_queues_if_last(sv, ss->cid);
    srv_log("end session %08x", ss->conv);
    pthread_mutex_lock(&sv->tab_mu);
    free(ss->kc);   /* konteks output KCP; mati bersama ks di session_kill */
    /* Bucket tidak lagi dipakai: jobs==0 (relay + penerima
     * datagram selesai) dan sesi sudah keluar tabel, jadi input
     * datagram baru tidak bisa menjangkaunya. */
    dnstt_udp_rate_destroy(&ss->egress_rate);
    dnstt_udp_rate_destroy(&ss->frag_rate);
    pthread_mutex_destroy(&ss->dgram_cipher_mu);
    pthread_mutex_destroy(&ss->dgram_mu);
    free(ss);
    pthread_mutex_unlock(&sv->tab_mu);
    return NULL;
}

/* ---------- beri makan paket (recvLoop Go) ---------- */

void dnstt_server_input(dnstt_server *sv, const void *addr, size_t addr_len,
                        const uint8_t *wire, size_t len) {
    if (sv->dead) return;
    uint16_t want = 0;
    if (sv->mode != DNSTT_MODE_AUTO) want = dnstt_mode_qtype(sv->mode);
    dnstt_query_info qi;
    int pr = dnstt_server_parse_query(wire, len, sv->domain, sv->max_udp, want, &qi);
    if (pr != 0) {
        { static _Atomic int qrx; int qn = atomic_fetch_add(&qrx, 1) + 1; if (len >= 100 && (qn <= 20 || qn % 20 == 0)) srv_log("[naik] server query wire=%zu pr=%d total=%d", len, pr, qn); } if (pr == -1) srv_log("[naik] server query ditolak wire=%zu", len);
        return;   /* -2: bukan query, abaikan */
    }
    record *rec = calloc(1, sizeof *rec);
    if (!rec) return;
    rec->qi = qi;
    if (addr_len > sizeof rec->addr) addr_len = sizeof rec->addr;
    memcpy(rec->addr, addr, addr_len); rec->addr_len = addr_len;
    if (qi.rcode == 0) {
        if (qi.is_dgram) {
            /* Query datagram v2 (label "d0"): LEWATI SELURUH loop paket
             * KCP — byte fragmen tidak boleh masuk ke KCP (akan membuat
             * sesi KCP palsu dengan conv sampah). */
            if (qi.payload_len >= 8) {
                memcpy(rec->cid, qi.payload, 8); rec->cid_valid = 1;
                rec->is_dgram = 1;
                dgram_handle_input(sv, rec);
            } else {
                qi.rcode = 3;   /* terlalu pendek untuk ClientID: NXDOMAIN ala Go */
                rec->qi.rcode = 3;
            }
        } else if (qi.payload_len >= 8) {
            memcpy(rec->cid, qi.payload, 8); rec->cid_valid = 1;
            /* nextPacket Go: byte >=224 = padding, selainnya panjang paket */
            size_t p = 8;
            while (p < qi.payload_len) {
                uint8_t b = qi.payload[p++];
                if (b >= 224) { p += b - 224; continue; }
                if (p + b > qi.payload_len) break;
                const uint8_t *pkt = qi.payload + p; size_t plen = b; p += b;
                if (plen < 4) continue;
                uint32_t conv = (uint32_t)pkt[0] | ((uint32_t)pkt[1] << 8) | ((uint32_t)pkt[2] << 16) | ((uint32_t)pkt[3] << 24);
                srv_session *cid_victim = NULL;
                pthread_mutex_lock(&sv->tab_mu);
                srv_session *ss = NULL;
                for (srv_session *s2 = sv->sessions; s2; s2 = s2->next)
                    if (s2->conv == conv && memcmp(s2->cid, rec->cid, 8) == 0) { ss = s2; break; }
                if (!ss && !sv->dead) {
                    /* GERBANG PRA-AUTENTIKASI: sesi baru (host ENet
                     * + thread servis + thread sesi) hanya dibuat
                     * untuk hello PSK yang proof-nya valid. Dulu
                     * paket upstream apa pun yang cukup panjang
                     * memaksa alokasi itu sebelum PSK terbukti:
                     * banjir CID/conv acak = resource exhaustion +
                     * sesi zombie tiap trial/reconnect. Verifikasi
                     * di luar tab_mu (HKDF+AEAD tidak menahan
                     * pemrosesan query lain), lalu lookup ulang. */
                    int is_hello = plen == 7 + DNSTT_PSK_HELLO_LEN &&
                        pkt[4] == 'H' &&
                        ((size_t)pkt[5] | ((size_t)pkt[6] << 8)) ==
                            DNSTT_PSK_HELLO_LEN;
                    pthread_mutex_unlock(&sv->tab_mu);
                    if (!is_hello ||
                        dnstt_psk_pkt_server_verify(sv->psk, pkt + 7,
                                                    DNSTT_PSK_HELLO_LEN) != 0)
                        continue; /* sampah/PSK salah: diam, tanpa alokasi */
                    pthread_mutex_lock(&sv->tab_mu);
                    for (srv_session *s2 = sv->sessions; s2; s2 = s2->next)
                        if (s2->conv == conv && memcmp(s2->cid, rec->cid, 8) == 0) { ss = s2; break; }
                    if (!ss) {
                        int total = 0, unauth = 0;
                        for (srv_session *s2 = sv->sessions; s2; s2 = s2->next) {
                            total++;
                            if (!s2->hs_done) unauth++;
                        }
                        if (total >= MAX_SESSIONS_TOTAL ||
                            unauth >= MAX_UNAUTH_SESSIONS) {
                            pthread_mutex_unlock(&sv->tab_mu);
                            /* Jangan diam: penolakan cap yang tak
                             * terlihat membuat diagnosa lapangan
                             * buta (regresi 2026-12-15). Redam 10 dtk. */
                            static _Atomic uint32_t last_gate_log_ms;
                            uint32_t gnow = dnstt_now_ms();
                            uint32_t gprev = atomic_load(&last_gate_log_ms);
                            if (gnow - gprev >= 10000 &&
                                atomic_compare_exchange_strong(
                                    &last_gate_log_ms, &gprev, gnow))
                                srv_log("gerbang pra-auth menolak hello: total %d unauth %d",
                                        total, unauth);
                            continue; /* client sah mengulang hello */
                        }
                    }
                }
                if (!ss && !sv->dead) {
                    ss = calloc(1, sizeof *ss);
                    if (ss) {
                        memcpy(ss->cid, rec->cid, 8); ss->conv = conv;
                        pthread_mutex_init(&ss->dgram_cipher_mu, NULL);
                        pthread_mutex_init(&ss->dgram_mu, NULL);
                        dnstt_udp_rate_init(&ss->egress_rate,
                                            DNSTT_UDP_RATE_PKT_PER_SEC,
                                            DNSTT_UDP_RATE_PKT_BURST,
                                            DNSTT_UDP_RATE_BYTE_PER_SEC,
                                            DNSTT_UDP_RATE_BYTE_BURST);
                        dnstt_udp_rate_init(&ss->frag_rate,
                                            DNSTT_UDP_RATE_FRAG_PER_SEC,
                                            DNSTT_UDP_RATE_FRAG_BURST, 0, 0);
                        dnstt_mode smode = DNSTT_MODE_TXT;
                        (void)server_effective_mode(sv, &qi, &smode);
                        ss->mode = smode;
                        memcpy(ss->src_addr, rec->addr, rec->addr_len);
                        ss->src_len = rec->addr_len;
                        ss->hello_qtype = qi.qtype;
                        ss->hello_edns = qi.requester_payload;
                        /* MTU dikunci room EDNS lantai 512 (session_mode_mtu):
                         * segmen harus utuh dalam satu respons berapa pun
                         * EDNS yang resolver iklankan belakangan, kalau tidak
                         * segmen besar di-stash selamanya. Promosi mode
                         * (a->aaaa) menaikkan MTU ini lagi di bawah. */
                        int mtu = session_mode_mtu(sv->max_udp, smode,
                                                   qi.requester_payload);
                        enet_out_ctx *kc = malloc(sizeof *kc);
                        if (kc) { kc->sv = sv; memcpy(kc->cid, rec->cid, 8); kc->dup_down = 0; }
                        ss->kc = kc;
                        ss->ks = kc ? dnstt_enet_new(conv, mtu, 1, enet_output, kc) : NULL;
                        if (ss->ks) {
                            dnstt_enet_set_response_budget(ss->ks,
                                downstream_enet_budget(smode,
                                    response_limit(smode,
                                                   qi.requester_payload)));
                        }
                        if (ss->ks) {
                            ss->in_table = 1; ss->last_seen_ms = dnstt_now_ms();
                            ss->created_ms = ss->last_seen_ms;
                            /* Batas sesi per CID: hitung sesi CID sama
                             * yang sudah ada (sebelum ss masuk tabel);
                             * bila sudah mencapai batas, conv tertua
                             * CID itu dibunuh sesudah kunci dilepas
                             * (session_kill mengunci tab_mu sendiri).
                             * Sesi baru tetap diterima — reconnect sah
                             * tidak pernah ditolak, zombie lama yang
                             * dikorbankan. */
                            {
                                int same = 0; srv_session *oldest = NULL;
                                for (srv_session *s2 = sv->sessions; s2; s2 = s2->next)
                                    if (memcmp(s2->cid, rec->cid, 8) == 0) {
                                        same++;
                                        if (!oldest || (int32_t)(s2->created_ms - oldest->created_ms) < 0) oldest = s2;
                                    }
                                if (same >= MAX_SESSIONS_PER_CID) cid_victim = oldest;
                            }
                            ss->next = sv->sessions; sv->sessions = ss;
                            struct session_start *st = malloc(sizeof *st);
                            int started = 0;
                            if (st) {
                                st->sv = sv; st->ss = ss;
                                pthread_t th;
                                if (pthread_create(&th, NULL, session_trampoline, st) == 0) { pthread_detach(th); started = 1; }
                                else free(st);
                            }
                            if (!started) {
                                /* Thread sesi tak jalan: cabut dari tabel &
                                 * bebaskan sekarang. Versi lama membiarkan
                                 * sesi zombie di tabel — menelan paket tanpa
                                 * pernah handshake sampai timeout reaper. */
                                sv->sessions = ss->next; ss->in_table = 0;
                                dnstt_enet_session_free(ss->ks);
                                free(ss->kc);
                                dnstt_udp_rate_destroy(&ss->egress_rate);
                                dnstt_udp_rate_destroy(&ss->frag_rate);
                                free(ss); ss = NULL;
                            }
                        } else {
                            free(kc);
                            dnstt_udp_rate_destroy(&ss->egress_rate);
                            dnstt_udp_rate_destroy(&ss->frag_rate);
                            free(ss); ss = NULL;
                        }
                    }
                }
                if (ss) {
                    /* Duplikat qtype A dari resolver/middlebox operator
                     * (lapangan 2026-12-16: klien manual AAAA, akun tidak
                     * dibagikan, tapi sesi mode=a lahir dari hello PSK
                     * valid yang sama): query AAAA digandakan jadi A
                     * dengan qname/payload identik. Bila duplikat A
                     * menang balapan, sesi lahir mode A; query AAAA
                     * berikutnya (CID+conv sama) menaikkan mode sesi.
                     * Record A untuk sesi non-A dijawab NODATA kosong
                     * (BUKAN NXDOMAIN: QNAME retry hello identik, dan
                     * NXDOMAIN di-negative-cache resolver untuk seluruh
                     * nama itu — RFC 2308 — sehingga query AAAA retry
                     * yang sama bisa ikut ditolak dari cache) dan
                     * paketnya TIDAK dimasukkan ke ENet: duplikat tidak
                     * boleh memajukan sequence, memicu ACK, atau
                     * mengganggu window sesi yang sudah jalan, di fase
                     * hello maupun data/poll. Respons A memang
                     * diabaikan klien AAAA; paket H/VERIFY yang terkemas
                     * ke sana hilang dan handshake macet 65 dtk.
                     * Klien A asli tidak terpengaruh: sesinya mode A,
                     * record-nya mode A. */
                    dnstt_mode qmode = DNSTT_MODE_TXT;
                    int dup_a = 0;
                    if (server_effective_mode(sv, &qi, &qmode)) {
                        if (ss->mode == DNSTT_MODE_A && qmode != DNSTT_MODE_A &&
                            mode_capacity_cached(qmode, 1400) >
                                mode_capacity_cached(DNSTT_MODE_A, 1400)) {
                            /* Promosi: paket pemicu ini tetap diproses
                             * di bawah (enet_input) dan record-nya
                             * dijawab format mode baru oleh send_record
                             * (tunggu maks 50 ms untuk paket downstream),
                             * jadi respons hello AAAA langsung terkirim
                             * di query ini, bukan menunggu retry. */
                            ss->mode = qmode;
                            ss->hello_qtype = qi.qtype;
                            dnstt_enet_set_response_budget(ss->ks,
                                downstream_enet_budget(qmode,
                                    response_limit(qmode,
                                                   qi.requester_payload)));
                            /* MTU ikut naik: sesi lahir mode A MTU-nya
                             * dikunci room A (~56), tanpa ini segmen
                             * downstream tetap sekecil mode A selamanya
                             * walau budget respons sudah AAAA. */
                            dnstt_enet_set_mtu(ss->ks,
                                session_mode_mtu(sv->max_udp, qmode,
                                                 qi.requester_payload));
                            srv_log("session %08x mode naik a->%s (duplikat qtype A resolver)",
                                    ss->conv, dnstt_mode_name(qmode));
                        } else if (qmode == DNSTT_MODE_A &&
                                   ss->mode != DNSTT_MODE_A) {
                            dup_a = 1;
                            rec->nodata = 1;
                        }
                    }
                    if (!dup_a) {
                        ss->last_seen_ms = dnstt_now_ms();
                        dnstt_enet_input(ss->ks, pkt, plen);
                    }
                }
                pthread_mutex_unlock(&sv->tab_mu);
                if (cid_victim) {
                    srv_log("session %08x ditutup: batas sesi per CID", cid_victim->conv);
                    session_kill(sv, cid_victim);
                }
            }
        } else {
            qi.rcode = 3;   /* terlalu pendek untuk ClientID: NXDOMAIN ala Go */
            rec->qi.rcode = 3;
        }
    }
    if (rec->nodata) { send_nodata(sv, rec); free(rec); return; }
    /* antrekan record (buang bila penuh, persis Go) */
    rec->queued_ms = dnstt_now_ms();
    pthread_mutex_lock(&sv->rq_mu);
    /* Keadilan multi-pengguna: satu CID tidak boleh memenuhi
     * seluruh antrean record dan membuat query pengguna lain
     * dibuang. Cap per CID hanya diperiksa saat antrean sudah
     * dalam (>256), jadi jalur normal tanpa biaya pindai. */
    int cid_full = 0;
    if (rec->cid_valid && sv->rq_count > 256) {
        int same = 0;
        for (record *r = sv->rq_head; r; r = r->next)
            if (r->cid_valid && memcmp(r->cid, rec->cid, 8) == 0 &&
                ++same >= 512) { cid_full = 1; break; }
    }
    if (!cid_full && sv->rq_count < RECORD_QUEUE_MAX) {
        if (sv->rq_tail) sv->rq_tail->next = rec; else sv->rq_head = rec;
        sv->rq_tail = rec; sv->rq_count++;
        rec = NULL;
    }
    pthread_mutex_unlock(&sv->rq_mu);
    if (rec) __atomic_add_fetch(&sv->drop_record_queue, 1, __ATOMIC_RELAXED);
    free(rec);
}

/* ---------- send thread (sendLoop Go) ---------- */
/* Ambil record berikutnya: record DATAGRAM didahulukan dari record
 * ENet (jitter fix 2026-12-15) — respons datagram membawa media
 * realtime, antre di belakang puluhan poll/data TCP hanya menambah
 * jitter, sedangkan TCP tahan tertunda beberapa ms. Anti-kelaparan:
 * bila kepala antrean sudah menunggu >100 ms, ambil kepala itu apa
 * pun jenisnya, jadi record ENet tidak pernah tertahan tanpa batas
 * oleh banjir datagram. */
static record *rq_pop(dnstt_server *sv) {
    pthread_mutex_lock(&sv->rq_mu);
    record *r = sv->rq_head;
    /* Fairness (lapangan 2026-12-16: browser QUIC jalan, Telegram
     * TCP stuck): prioritas datagram mutlak membuat record ENet
     * (ACK/buka stream) selalu di belakang banjir datagram.
     * Maks 2 record datagram beruntun selama ada record ENet
     * menunggu; sesudah itu ENet jalan. Media realtime tetap
     * dapat 2/3 giliran send thread. */
    if (r && !r->is_dgram && sv->rq_dgram_streak < 1 &&
        (int32_t)(dnstt_now_ms() - r->queued_ms) <= 100) {
        record **pp = &sv->rq_head;
        while (*pp && !(*pp)->is_dgram) pp = &(*pp)->next;
        if (*pp) {
            r = *pp;
            *pp = r->next;
            if (sv->rq_tail == r) {
                sv->rq_tail = sv->rq_head;
                while (sv->rq_tail && sv->rq_tail->next)
                    sv->rq_tail = sv->rq_tail->next;
            }
            r->next = NULL;
            sv->rq_count--;
            sv->rq_dgram_streak++;
            pthread_mutex_unlock(&sv->rq_mu);
            return r;
        }
        r = sv->rq_head;
    }
    if (r) {
        sv->rq_head = r->next;
        if (!sv->rq_head) sv->rq_tail = NULL;
        sv->rq_count--;
        sv->rq_dgram_streak = r->is_dgram ? sv->rq_dgram_streak + 1 : 0;
    }
    pthread_mutex_unlock(&sv->rq_mu);
    return r;
}
static int rq_nonempty(dnstt_server *sv) {
    pthread_mutex_lock(&sv->rq_mu);
    int n = sv->rq_count;
    pthread_mutex_unlock(&sv->rq_mu);
    return n > 0;
}

static void send_record(dnstt_server *sv, record *rec) {
    uint8_t wire[8192];
    if (rec->nodata) {
        /* NODATA murni untuk duplikat qtype A: QR=1 AA=1 RCODE=0
         * ANCOUNT=0 NSCOUNT=0 ARCOUNT=0, tanpa SOA authority dan
         * tanpa OPT, supaya resolver tidak men-negative-cache nama
         * ini (RFC 2308 hanya meng-cache NXDOMAIN / NODATA+SOA).
         * Tidak mengonsumsi antrean downstream. */
        send_nodata(sv, rec);
        return;
    }
    if (rec->qi.rcode != 0 || !rec->cid_valid) {
        int w = dnstt_server_build_error(&rec->qi, wire, sizeof wire);
        if (w > 0) sv->tp.send_wire(sv->tp.ctx, rec->addr, rec->addr_len, wire, (size_t)w);
        return;
    }
    dnstt_mode mode = DNSTT_MODE_TXT;
    (void)server_effective_mode(sv, &rec->qi, &mode);
    /* Pengaman kedua duplikat A (datagram DAN ENet): record A yang
     * antre sebelum promosi sesi tercatat tidak boleh mengemas
     * downstream ke respons A (budget 207, klien AAAA
     * mengabaikannya, data hilang). NODATA kosong saja.
     * Lapangan/test carrier 2026-12-16: jalur ENet belum dijaga,
     * record A pra-promosi membocorkan paket downstream. */
    if (mode == DNSTT_MODE_A) {
        int sess_non_a = 0;
        pthread_mutex_lock(&sv->tab_mu);
        for (srv_session *s2 = sv->sessions; s2; s2 = s2->next)
            if (memcmp(s2->cid, rec->cid, 8) == 0 &&
                s2->mode != DNSTT_MODE_A) sess_non_a = 1;
        pthread_mutex_unlock(&sv->tab_mu);
        if (sess_non_a) {
            send_nodata(sv, rec);
            return;
        }
    }
    /* Anggaran response = yang diiklankan resolver (requester_payload),
     * dibatasi 4096 — SAMA untuk semua mode termasuk TXT/ATXT (dulu TXT
     * memakai sv->max_udp = flag -mtu, mentok 1400). Jadi satu response
     * bisa memuat ~3 segmen KCP saat resolver mengiklankan 4096, bukan
     * cuma 1 segmen. Bila resolver/client hanya mengiklankan 1400
     * (fallback), anggaran otomatis turun ke 1400. */
    int limit = response_limit(mode, rec->qi.requester_payload);
    int budget = mode_budget_qname(mode, limit, &rec->qi); int budget_hard = budget;
    /* Record basi: query sudah lama kedaluwarsa di resolver/client;
     * mengemas H/VERIFY ke respons ini membuangnya (ID tak cocok /
     * resolver sudah menyerah) dan mengunci backlog. Lewati tanpa
     * mengonsumsi antrean downstream. */
    if (rec->queued_ms &&
        (uint32_t)(dnstt_now_ms() - rec->queued_ms) > 3000)
        return;
    /* Selama handshake sesi CID ini belum selesai, respons dibuat
     * KECIL (budget <=240 B): backlog H duplikat/retransmit tidak
     * boleh mengisi respons AAAA sampai penuh (~1400 B wire) yang
     * hilang di jalur seluler, karena respons penuh yang hilang
     * menjaga backlog tetap penuh = kunci mati sampai deadline
     * 65 dtk (regresi 2026-12-15). Sesudah hs_done budget penuh. */
    if (/* cap total respons 80, datagram juga: multi-record besar ditolak CRC */ 1 &&
        (mode == DNSTT_MODE_A || mode == DNSTT_MODE_AAAA ||
         mode == DNSTT_MODE_NAPTR || mode == DNSTT_MODE_MX ||
         mode == DNSTT_MODE_SRV || mode == DNSTT_MODE_PTR ||
         mode == DNSTT_MODE_CNAME)) {
        /* Mode jalur by.U: paket server muat di 240. Mode raw
         * besar (TXT dll) paketnya bisa >240 dan cap ini akan
         * membuatnya tidak pernah terkirim. NAPTR dulu tidak
         * dicap: respons hello penuh hilang, tidak konek. */
        int hs_done = 1, any = 0;
        pthread_mutex_lock(&sv->tab_mu);
        for (srv_session *s2 = sv->sessions; s2; s2 = s2->next)
            if (memcmp(s2->cid, rec->cid, 8) == 0) {
                any = 1;
                if (!s2->hs_done) hs_done = 0;
            }
        pthread_mutex_unlock(&sv->tab_mu);
        budget_hard = budget; (void)any; if (budget > 80) budget = 80; (void)hs_done;
    }
    int framed = dnstt_mode_framed(mode);
    uint8_t *payload = malloc(8192);
    if (!payload) return;
    size_t used = 0;
    uint64_t dgram_packed = 0;   /* fragmen datagram dalam respons ini */
    uint64_t dgram_stale = 0;  uint8_t *enet_packed_pkts[128]; size_t enet_packed_lens[128]; uint32_t enet_packed_ms[128]; int enet_npacked = 0;    /* fragmen basi dibuang respons ini */
    if (rec->is_dgram) {
        /* Respons datagram: ambil fragmen dari antrean downstream
         * datagram CID itu (stash dulu, lalu antrean — cermin logika
         * KCP), kemas dengan framing/budget yang SAMA seperti KCP
         * (prefix uint16 len di mode framed; di mode NS mentah, kemas
         * fragmen mentah berurutan — fragmen self-delimiting, client
         * memindai magic+total_len). Kemas fragmen sebanyak mungkin
         * dalam SATU respons sesuai budget — JANGAN satu fragmen per
         * respons. Bila antrean kosong, tunggu sampai
         * MAX_RESPONSE_DELAY_MS lalu jawab kosong. JANGAN PERNAH
         * menaruh paket KCP di respons datagram, dan sebaliknya. */
        int first = 1;
        uint32_t deadline = dnstt_now_ms() + MAX_RESPONSE_DELAY_MS;
        /* Fragmen yang tidak muat di respons ini DILEWATI (bukan
         * head-of-line blocking): fragmen lebih kecil di belakangnya
         * tetap dikemas, yang dilewati dikembalikan ke kepala antrean
         * sesudahnya dengan urutan asal (stash-skip 2026-12-12 —
         * fragmen besar era EDNS 1232 tidak boleh menunda balasan
         * kecil yang muat di budget clamp 1024). Pindai maks 64
         * fragmen lewatan per respons supaya satu respons tidak
         * menyapu seluruh antrean. */
        uint8_t *skip[65]; size_t skip_len[65]; uint32_t skip_ms[65];
        int nskip = 0, stash_tried = 0;
        for (;;) {
            uint8_t *pkt = NULL; size_t pkt_len = 0; uint32_t pkt_stash_ms = 0;
            if (!stash_tried) {
                stash_tried = 1;
                pthread_mutex_lock(&sv->dg_mu);
                dgram_queue *dq = dgram_queue_for(sv, rec->cid, 0);
                if (dq && dq->stash) {
                    pkt = dq->stash; pkt_len = dq->stash_len; pkt_stash_ms = dq->stash_ms;
                    dq->stash = NULL; dq->stash_len = 0; dq->stash_ms = 0;
                }
                pthread_mutex_unlock(&sv->dg_mu);
            }
            if (!pkt) {
                dgram_node *n = dgram_queue_pop(sv, rec->cid);
                if (n) { pkt = n->data; pkt_len = n->len;
                         pkt_stash_ms = n->queued_ms; free(n); }
            }
            if (!pkt) {
                if (!first) break;
                if ((int32_t)(dnstt_now_ms() - deadline) >= 0) break;
                if (rq_nonempty(sv)) break;         /* query baru: kirim yang ada */
                struct timespec ts = { 0, 2 * 1000 * 1000 };
                nanosleep(&ts, NULL);
                continue;
            }
            /* Fragmen basi (>1 dtk antre) dibuang, jangan dikirim
             * (jitter fix 2026-12-15): antrean downstream FIFO 256
             * fragmen tanpa kedaluwarsa berarti saat jemput client
             * tersendat, media lama tetap dikirim berurutan di
             * depan media segar — latensi menumpuk sampai antrean
             * penuh lalu fragmen BARU yang dibuang (tail-drop).
             * Datagram realtime yang sudah >1 dtk di antrean tidak
             * berguna lagi bagi endpoint; membuangnya membebaskan
             * budget respons untuk fragmen segar. Datagram yang
             * sebagian fragmennya terbuang memang tidak lengkap —
             * sama seperti loss biasa, endpoint yang mengulang. */
            if (pkt_stash_ms &&
                (uint32_t)(dnstt_now_ms() - pkt_stash_ms) > 1000) {
                free(pkt);
                dgram_stale++;
                continue;
            }
            size_t cost = framed ? pkt_len + 2 : pkt_len;
            if (used == 0 && (int)cost > budget && (int)cost <= budget_hard && (int)cost <= 90) budget = (int)cost; /* guard paket pertama: kirim sendiri, jangan stash/drop berulang */ if ((int)(used + cost) > budget) {
                /* Tidak muat di sisa budget. Bila fragmen ini lebih
                 * besar dari budget PENUH respons ini (EDNS turun /
                 * clamp) dan sudah >2 dtk di stash, buang + hitung
                 * supaya tidak menyumbat selamanya (datagram tanpa
                 * kirim-ulang level tunnel; aplikasi yang mengulang).
                 * Selain itu lewati: kemas yang lebih kecil di
                 * belakangnya, kembalikan yang dilewati nanti. */
                if ((int)cost > budget && pkt_stash_ms &&
                    (uint32_t)(dnstt_now_ms() - pkt_stash_ms) > 2000) {
                    free(pkt);
                    dgram_down_count(sv, rec->cid, 0, 1);
                    continue;
                }
                if ((int)cost > budget) {
                    /* Log server saja, diredam 5 dtk per antrean:
                     * limit respons ini + rentang EDNS sesi +
                     * minimum jendela, supaya clamp terlihat. */
                    uint32_t now = dnstt_now_ms();
                    int do_log = 0;
                    pthread_mutex_lock(&sv->dg_mu);
                    dgram_queue *dq = dgram_queue_for(sv, rec->cid, 1);
                    if (dq && (int32_t)(now - dq->stash_log_ms) >= 5000) {
                        dq->stash_log_ms = now; do_log = 1;
                    }
                    pthread_mutex_unlock(&sv->dg_mu);
                    if (do_log) {
                        int emin = 0, emax = 0, ewin = 0;
                        pthread_mutex_lock(&sv->tab_mu);
                        for (srv_session *ss = sv->sessions; ss; ss = ss->next)
                            if (memcmp(ss->cid, rec->cid, 8) == 0 &&
                                ss->dgram_ready) {
                                emin = ss->dgram_edns_min;
                                emax = ss->dgram_edns_max;
                                ewin = ss->dgram_edns_win_min;
                                break;
                            }
                        pthread_mutex_unlock(&sv->tab_mu);
                        srv_log("stash fragmen datagram: cost %d > budget %d (mode %d limit %d edns sesi min %d maks %d jendela30 %d)",
                                (int)cost, budget, (int)mode, limit,
                                emin, emax, ewin);
                    }
                }
                skip[nskip] = pkt; skip_len[nskip] = pkt_len;
                skip_ms[nskip] = pkt_stash_ms; nskip++;
                if (nskip >= 65) break;   /* batas pindai respons ini */
                continue;
            }
            if (framed) {
                payload[used++] = (uint8_t)(pkt_len >> 8);
                payload[used++] = (uint8_t)pkt_len;
            }
            memcpy(payload + used, pkt, pkt_len); used += pkt_len;
            free(pkt);
            dgram_packed++;
            first = 0;
        }
        dgram_queue_requeue_front(sv, rec->cid, skip, skip_len, skip_ms, nskip);
    } else {
    int first = 1;
    uint32_t deadline = dnstt_now_ms() + MAX_RESPONSE_DELAY_MS;
    /* Paket yang tidak muat di sisa budget DILEWATI (cermin jalur
     * datagram): paket lebih kecil di belakangnya tetap dikemas,
     * yang dilewati kembali ke kepala antrean urutan asal. Dulu
     * paket pertama yang tidak muat menghentikan pengemasan
     * (head-of-line blocking). Paket basi >10 dtk dibuang: ENet
     * akan retransmit bila masih dibutuhkan, dan paket yang
     * sudah ter-ACK tidak boleh mencuri budget respons segar. */
    uint8_t *skip[65]; size_t skip_len[65]; uint32_t skip_ms[65];
    int nskip = 0, stash_tried = 0;
    for (;;) {
        uint8_t *pkt = NULL; size_t pkt_len = 0; uint32_t pkt_ms = 0;
        if (!stash_tried) {
            stash_tried = 1;
            pthread_mutex_lock(&sv->dq_mu);
            cid_queue *q = queue_for(sv, rec->cid, 0);
            if (q && q->stash) {
                pkt = q->stash; pkt_len = q->stash_len; pkt_ms = q->stash_ms;
                q->stash = NULL; q->stash_len = 0; q->stash_ms = 0;
            }
            pthread_mutex_unlock(&sv->dq_mu);
        }
        if (!pkt) {
            pkt_node *n = queue_pop(sv, rec->cid);
            if (n) { pkt = n->data; pkt_len = n->len; pkt_ms = n->queued_ms; free(n); }
        }
        if (!pkt) {
            if (!first) break;
            if ((int32_t)(dnstt_now_ms() - deadline) >= 0) break;
            if (rq_nonempty(sv)) break;
            struct timespec ts = { 0, 2 * 1000 * 1000 };
            nanosleep(&ts, NULL);
            continue;
        }
        /* JANGAN stale-drop paket ENet: fragmen tertua justru
         * yang memblokir HOL channel; membuangnya memaksa
         * retransmit masuk ekor antrean yang sama -> siklus
         * unacked/retrans (lapangan PR28). FIFO tertua dulu
         * adalah urutan yang benar; duplikat ter-ACK ditolak
         * ENet penerima. */
        size_t cost = framed ? pkt_len + 2 : pkt_len;
        if (used == 0 && (int)cost > budget && (int)cost <= budget_hard && (int)cost <= 90) budget = (int)cost; /* guard paket pertama: kirim sendiri, jangan stash/drop berulang */ if ((int)(used + cost) > budget) {
            if ((int)cost > budget &&
                (uint32_t)(dnstt_now_ms() - pkt_ms) > 2000) {
                /* Lebih besar dari budget penuh (EDNS turun) dan
                 * sudah lama menunggu: buang supaya tidak
                 * menyumbat selamanya; ENet retransmit dengan
                 * MTU sesi yang memang <= room 512. */
                free(pkt);
                continue;
            }
            if (used == 0 && (int)cost > budget)
                srv_log("stash paket pertama: cost %d > budget %d (mode %d)",
                        (int)cost, budget, (int)mode);
            skip[nskip] = pkt; skip_len[nskip] = pkt_len;
            skip_ms[nskip] = pkt_ms; nskip++;
            if (nskip >= 65) break;
            continue;
        }
        if (framed) {
            payload[used++] = (uint8_t)(pkt_len >> 8);
            payload[used++] = (uint8_t)pkt_len;
        }
        memcpy(payload + used, pkt, pkt_len); used += pkt_len; if (enet_npacked < 128) { enet_packed_pkts[enet_npacked] = pkt; enet_packed_lens[enet_npacked] = pkt_len; enet_packed_ms[enet_npacked] = pkt_ms; enet_npacked++; } else free(pkt); first = 0; } queue_requeue_front(sv, rec->cid, skip, skip_len, skip_ms, nskip);
    } /* else: respons KCP */
    /* Mode A/AAAA chunked: potongan terakhir dibantali nol oleh encoder
     * (di dalam build_response) — kapasitas sudah menghitungnya secara
     * persis, jadi tidak ada bantalan frame lagi di sini. Bantalan nol
     * di ujung stream tidak pernah sampai ke KCP: deframer client hanya
     * memberi makan frame yang utuh. */
    if (used >= 64) { uint32_t hh = 2166136261u; for (size_t i = 0; i < used; i++) { hh ^= payload[i]; hh *= 16777619u; } fprintf(stderr, "[tx] plen=%zu hash=%08x mode=%d\n", used, hh, (int)mode); }
    int w = dnstt_server_build_response(&rec->qi, mode, payload, used, wire, sizeof wire);
    free(payload);
    if (w < 0) { queue_requeue_front(sv, rec->cid, enet_packed_pkts, enet_packed_lens, enet_packed_ms, enet_npacked); dgram_down_count(sv, rec->cid, 0, dgram_packed + dgram_stale); return; }
    if (w > limit) {
        /* JANGAN potong: response terpotong (TC) = frame rusak di client,
         * paket downstream di dalamnya hilang dan KCP harus kirim ulang.
         * Anggaran di atas sudah menjaga w <= limit; kalau ini masih
         * terjadi berarti ada bug — buang saja response-nya (client
         * menganggapnya hilang, KCP kirim ulang) daripada mengirim
         * data rusak. */
        srv_log("response %d byte melebihi batas %d (mode %d): dibuang, bukan dipotong", w, limit, (int)mode);
        queue_requeue_front(sv, rec->cid, enet_packed_pkts, enet_packed_lens, enet_packed_ms, enet_npacked); dgram_down_count(sv, rec->cid, 0, dgram_packed + dgram_stale);
        return;
    }
    sv->tp.send_wire(sv->tp.ctx, rec->addr, rec->addr_len, wire, (size_t)w);
    if (!rec->is_dgram) { pthread_mutex_lock(&sv->dq_mu); cid_queue *cq = queue_for(sv, rec->cid, 1); if (cq) { cq->packed_total += (uint64_t)enet_npacked; cq->sent_resp++; cq->sent_bytes += used; } pthread_mutex_unlock(&sv->dq_mu); for (int i = 0; i < enet_npacked; i++) free(enet_packed_pkts[i]); } dgram_down_count(sv, rec->cid, dgram_packed, dgram_stale);
}

static void *send_main(void *arg) {
    dnstt_server *sv = arg;
    while (!sv->dead) {
        record *rec = rq_pop(sv);
        if (!rec) {
            struct timespec ts = { 0, 2 * 1000 * 1000 };
            nanosleep(&ts, NULL);
            continue;
        }
        send_record(sv, rec);
        free(rec);
    }
    return NULL;
}

/* ---------- reaper sesi idle ---------- */
/* Snapshot berkala (diagnostik): satu baris per stream yang masih
 * terbuka, tiap ~10 detik — stream yang macet tetap terbuka
 * ber menit-menit, jadi log akhir saja telat untuk mendiagnosis.
 * Dipanggil dari thread reaper (sudah ada).
 * Urutan kunci tab_mu -> ks->mu sama seperti dnstt_server_input
 * (tab_mu -> dnstt_kcp_stream_input) dan session_kill, jadi tidak
 * ada inversi. Sesi yang masih di tabel selalu punya ks yang hidup
 * (ks baru dibebaskan thread sesi setelah session_kill mencabutnya
 * dari tabel). Bila tidak ada stream terbuka, tidak ada baris. */
static void snapshot_streams(dnstt_server *sv) {
    /* Audit 2026-12-12: dulu srv_log (fprintf+localtime) dipanggil di
     * bawah tab_mu, memblokir pemrosesan query selama log ditulis, dan
     * SEMUA stream dilog tiap ~10 dtk walau tidak berubah (penyumbang
     * 122rb baris/24jam). Sekarang: salin angka di bawah kunci, log
     * SESUDAH kunci dilepas, dan hanya baris yang angkanya berubah
     * sejak snapshot terakhir. Counter buang antrean ikut dilog di
     * sini, hanya bila berubah. */
    typedef struct { uint32_t conv, sid, unacked, retrans, queued; uint64_t up, down; } snap_stream;
    typedef struct {
        uint32_t conv; uint64_t q, frag, sent, qfull;
        uint64_t down_rx, down_unknown, down_queued, down_to_client, down_dropped;
        uint64_t blocked, rate;
        int depth_enet, depth_dgram; /* kedalaman antrean saat snapshot */
    } snap_dgram;
    snap_stream *streams = NULL; size_t nstreams = 0, capstreams = 0;
    snap_dgram *dgrams = NULL; size_t ndgrams = 0, capdgrams = 0; typedef struct { uint32_t conv; uint64_t queued, packed, resp, bytes; int depth; } snap_down; snap_down *downs = NULL; size_t ndowns = 0, capdowns = 0;
    pthread_mutex_lock(&sv->tab_mu);
    for (srv_session *ss = sv->sessions; ss; ss = ss->next) {
        uint64_t down_rx = __atomic_load_n(&ss->dgram_down_rx, __ATOMIC_RELAXED);
        uint64_t down_unknown = __atomic_load_n(&ss->dgram_down_unknown, __ATOMIC_RELAXED);
        uint64_t down_queued = __atomic_load_n(&ss->dgram_down_queued, __ATOMIC_RELAXED);
        uint64_t down_to_client = __atomic_load_n(&ss->dgram_down_to_client, __ATOMIC_RELAXED);
        uint64_t down_dropped = __atomic_load_n(&ss->dgram_down_dropped, __ATOMIC_RELAXED);
        uint64_t blocked = 0, rate_e = 0, rate_f = 0;
        dnstt_udp_rate_stats(&ss->egress_rate, &blocked, &rate_e);
        dnstt_udp_rate_stats(&ss->frag_rate, NULL, &rate_f);
        uint64_t rate = rate_e + rate_f;
        /* blocked/rate relay saja (tanpa kueri datagram) juga
         * harus masuk log server. */
        if ((ss->dgram_q > 0 || blocked > 0 || rate > 0)
            && (ss->dgram_q != ss->dgram_rep_q || __atomic_load_n(&ss->dgram_frag, __ATOMIC_RELAXED) != ss->dgram_rep_frag
                || __atomic_load_n(&ss->dgram_sent, __ATOMIC_RELAXED) != ss->dgram_rep_sent || ss->dgram_qfull != ss->dgram_rep_qfull
                || down_rx != ss->dgram_rep_down_rx
                || down_unknown != ss->dgram_rep_down_unknown
                || down_queued != ss->dgram_rep_down_queued
                || down_to_client != ss->dgram_rep_down_to_client
                || down_dropped != ss->dgram_rep_down_dropped
                || blocked != ss->dgram_rep_blocked
                || rate != ss->dgram_rep_rate)) {
            if (ndgrams == capdgrams) {
                size_t nc = capdgrams ? capdgrams * 2 : 8;
                snap_dgram *nb = realloc(dgrams, nc * sizeof *nb);
                if (!nb) break;
                dgrams = nb; capdgrams = nc;
            }
            dgrams[ndgrams].conv = ss->conv;
            dgrams[ndgrams].q = ss->dgram_q; dgrams[ndgrams].frag = __atomic_load_n(&ss->dgram_frag, __ATOMIC_RELAXED);
            dgrams[ndgrams].sent = __atomic_load_n(&ss->dgram_sent, __ATOMIC_RELAXED); dgrams[ndgrams].qfull = ss->dgram_qfull;
            dgrams[ndgrams].down_rx = down_rx;
            dgrams[ndgrams].down_unknown = down_unknown;
            dgrams[ndgrams].down_queued = down_queued;
            dgrams[ndgrams].down_to_client = down_to_client;
            dgrams[ndgrams].down_dropped = down_dropped;
            dgrams[ndgrams].blocked = blocked;
            dgrams[ndgrams].rate = rate;
            ndgrams++;
            ss->dgram_rep_q = ss->dgram_q; ss->dgram_rep_frag = __atomic_load_n(&ss->dgram_frag, __ATOMIC_RELAXED);
            ss->dgram_rep_sent = __atomic_load_n(&ss->dgram_sent, __ATOMIC_RELAXED); ss->dgram_rep_qfull = ss->dgram_qfull;
            ss->dgram_rep_down_rx = down_rx;
            ss->dgram_rep_down_unknown = down_unknown;
            ss->dgram_rep_down_queued = down_queued;
            ss->dgram_rep_down_to_client = down_to_client;
            ss->dgram_rep_down_dropped = down_dropped;
            ss->dgram_rep_blocked = blocked;
            ss->dgram_rep_rate = rate;
            /* Kedalaman antrean (bukan kumulatif): antre 14153
             * lapangan 2026-12-16 terbaca sebagai kedalaman padahal
             * counter kumulatif. Urutan kunci tab->dq/dg sama
             * seperti purge_queues_if_last. */
            dgrams[ndgrams - 1].depth_enet = -1;
            dgrams[ndgrams - 1].depth_dgram = -1;
            pthread_mutex_lock(&sv->dq_mu);
            cid_queue *cq = queue_for(sv, ss->cid, 0);
            if (cq) dgrams[ndgrams - 1].depth_enet = cq->count + (cq->stash ? 1 : 0);
            pthread_mutex_unlock(&sv->dq_mu);
            pthread_mutex_lock(&sv->dg_mu);
            dgram_queue *dq2 = dgram_queue_for(sv, ss->cid, 0);
            if (dq2) dgrams[ndgrams - 1].depth_dgram = dq2->count + (dq2->stash ? 1 : 0);
            pthread_mutex_unlock(&sv->dg_mu);
        }
        { uint64_t dq_queued = 0, dq_packed = 0, dq_resp = 0, dq_bytes = 0; int dq_depth = -1; pthread_mutex_lock(&sv->dq_mu); cid_queue *cq = queue_for(sv, ss->cid, 0); if (cq) { dq_queued = cq->queued_total; dq_packed = cq->packed_total; dq_resp = cq->sent_resp; dq_bytes = cq->sent_bytes; dq_depth = cq->count + (cq->stash ? 1 : 0); } pthread_mutex_unlock(&sv->dq_mu); if (dq_queued != ss->down_rep_queued || dq_packed != ss->down_rep_packed || dq_resp != ss->down_rep_resp || dq_bytes != ss->down_rep_bytes) { if (ndowns == capdowns) { size_t nc = capdowns ? capdowns * 2 : 8; snap_down *nb = realloc(downs, nc * sizeof *nb); if (nb) { downs = nb; capdowns = nc; } } if (ndowns < capdowns) { downs[ndowns].conv = ss->conv; downs[ndowns].queued = dq_queued; downs[ndowns].packed = dq_packed; downs[ndowns].resp = dq_resp; downs[ndowns].bytes = dq_bytes; downs[ndowns].depth = dq_depth; ndowns++; } ss->down_rep_queued = dq_queued; ss->down_rep_packed = dq_packed; ss->down_rep_resp = dq_resp; ss->down_rep_bytes = dq_bytes; } } if (!ss->streams) continue;
        uint32_t unacked = 0, retrans = 0, queued = 0;
        dnstt_enet_stats(ss->ks, &unacked, &retrans, &queued);
        for (stream_stats *st = ss->streams; st; st = st->next) {
            uint64_t up = __atomic_load_n(&st->up, __ATOMIC_RELAXED);
            uint64_t down = __atomic_load_n(&st->down, __ATOMIC_RELAXED);
            if (up == st->rep_up && down == st->rep_down) continue;
            st->rep_up = up; st->rep_down = down;
            if (nstreams == capstreams) {
                size_t nc = capstreams ? capstreams * 2 : 16;
                snap_stream *nb = realloc(streams, nc * sizeof *nb);
                if (!nb) break;
                streams = nb; capstreams = nc;
            }
            streams[nstreams].conv = st->conv; streams[nstreams].sid = st->sid;
            streams[nstreams].unacked = unacked; streams[nstreams].retrans = retrans;
            streams[nstreams].queued = queued;
            streams[nstreams].up = up; streams[nstreams].down = down;
            nstreams++;
        }
    }
    pthread_mutex_unlock(&sv->tab_mu);
    for (size_t i = 0; i < ndgrams; i++)
        srv_log("datagram sesi %08x: kueri %llu, fragmen %llu, terkirim %llu, antre-penuh %llu, "
                "balasan %llu, tak-dikenal %llu, antre-total %llu, ke-client %llu, buang %llu, "
                "blokir %llu, batas %llu, kedalaman enet %d dgram %d",
                dgrams[i].conv, (unsigned long long)dgrams[i].q,
                (unsigned long long)dgrams[i].frag,
                (unsigned long long)dgrams[i].sent,
                (unsigned long long)dgrams[i].qfull,
                (unsigned long long)dgrams[i].down_rx,
                (unsigned long long)dgrams[i].down_unknown,
                (unsigned long long)dgrams[i].down_queued,
                (unsigned long long)dgrams[i].down_to_client,
                (unsigned long long)dgrams[i].down_dropped,
                (unsigned long long)dgrams[i].blocked,
                (unsigned long long)dgrams[i].rate,
                dgrams[i].depth_enet, dgrams[i].depth_dgram);
    for (size_t i = 0; i < ndowns; i++) srv_log("downstream sesi %08x: antre %llu kemas %llu respons %llu byte %llu kedalaman %d", downs[i].conv, (unsigned long long)downs[i].queued, (unsigned long long)downs[i].packed, (unsigned long long)downs[i].resp, (unsigned long long)downs[i].bytes, downs[i].depth); for (size_t i = 0; i < nstreams; i++)
        srv_log("stream %08x:%u hidup: naik %llu B, turun %llu B (enet unacked %u, retrans %u, antre %u B)",
                streams[i].conv, streams[i].sid,
                (unsigned long long)streams[i].up, (unsigned long long)streams[i].down,
                streams[i].unacked, streams[i].retrans, streams[i].queued);
    free(dgrams); free(downs); free(streams);
    uint64_t dk = __atomic_load_n(&sv->drop_enet_queue, __ATOMIC_RELAXED);
    uint64_t dr = __atomic_load_n(&sv->drop_record_queue, __ATOMIC_RELAXED);
    if (dk != sv->drop_rep_enet || dr != sv->drop_rep_record) {
        sv->drop_rep_enet = dk; sv->drop_rep_record = dr;
        srv_log("antrean buang: kcp %llu, record %llu (total sejak start)",
                (unsigned long long)dk, (unsigned long long)dr);
    }
}
static void *reaper_main(void *arg) {
    dnstt_server *sv = arg;
    uint32_t last_snap_ms = dnstt_now_ms();
    while (!sv->dead) {
        for (int i = 0; i < 100 && !sv->dead; i++) {
            struct timespec ts = { 0, 200 * 1000 * 1000 };
            nanosleep(&ts, NULL);
            uint32_t now = dnstt_now_ms();
            if ((int32_t)(now - last_snap_ms) >= 10000) {
                last_snap_ms = now;
                snapshot_streams(sv);
            }
        }
        uint32_t now = dnstt_now_ms();
        pthread_mutex_lock(&sv->tab_mu);
        srv_session *victims = NULL;
        srv_session **pp = &sv->sessions;
        while (*pp) {
            srv_session *ss = *pp;
            if (!ss->dying
                && ((uint32_t)(now - ss->last_seen_ms) > SESSION_TIMEOUT_MS
                    || (!ss->hs_done && (uint32_t)(now - ss->created_ms) > HANDSHAKE_TIMEOUT_MS + 5000))) {
                *pp = ss->next; ss->in_table = 0; ss->dying = 1;
                ss->next = victims; victims = ss;
            } else pp = &(*pp)->next;
        }
        pthread_mutex_unlock(&sv->tab_mu);
        while (victims) {
            srv_session *ss = victims; victims = ss->next;
            srv_log("session %08x timeout, ditutup", ss->conv);
            session_kill(sv, ss);   /* membangunkan thread sesi; ia membebaskan ss */
        }
    }
    return NULL;
}

dnstt_server *dnstt_server_new(const dnstt_server_transport *tp, const char *domain,
                               const uint8_t psk[32], const char *upstream,
                               dnstt_mode mode, int max_udp) {
    dnstt_server *sv = calloc(1, sizeof *sv);
    if (!sv) return NULL;
    sv->tp = *tp;
    snprintf(sv->domain, sizeof sv->domain, "%s", domain);
    memcpy(sv->psk, psk, 32);
    snprintf(sv->upstream, sizeof sv->upstream, "%s", upstream);
    sv->mode = mode;
    sv->max_udp = max_udp;
    pthread_mutex_init(&sv->tab_mu, NULL);
    pthread_mutex_init(&sv->dq_mu, NULL);
    pthread_mutex_init(&sv->dg_mu, NULL);
    pthread_mutex_init(&sv->rq_mu, NULL);
    if (pthread_create(&sv->send_thread, NULL, send_main, sv) != 0) { free(sv); return NULL; }
    if (pthread_create(&sv->reaper_thread, NULL, reaper_main, sv) != 0) { sv->dead = 1; pthread_join(sv->send_thread, NULL); free(sv); return NULL; }
    return sv;
}

void dnstt_server_set_udp_factory(dnstt_server *sv,
                                  dnstt_udp_transport_factory factory,
                                  void *factory_ctx) {
    sv->udp_factory = factory;
    sv->udp_factory_ctx = factory_ctx;
}

int dnstt_server_dgram_down_stats(dnstt_server *sv, const uint8_t cid[8],
                                  uint64_t *rx_out, uint64_t *unknown_out,
                                  uint64_t *queued_out, uint64_t *to_client_out,
                                  uint64_t *dropped_out) {
    if (!sv || !cid) return -1;
    int found = -1;
    pthread_mutex_lock(&sv->tab_mu);
    for (srv_session *ss = sv->sessions; ss; ss = ss->next) {
        if (memcmp(ss->cid, cid, 8) == 0 && ss->dgram_ready) {
            if (rx_out) *rx_out = __atomic_load_n(&ss->dgram_down_rx, __ATOMIC_RELAXED);
            if (unknown_out) *unknown_out = __atomic_load_n(&ss->dgram_down_unknown, __ATOMIC_RELAXED);
            if (queued_out) *queued_out = __atomic_load_n(&ss->dgram_down_queued, __ATOMIC_RELAXED);
            if (to_client_out) *to_client_out = __atomic_load_n(&ss->dgram_down_to_client, __ATOMIC_RELAXED);
            if (dropped_out) *dropped_out = __atomic_load_n(&ss->dgram_down_dropped, __ATOMIC_RELAXED);
            found = 0;
            break;
        }
    }
    pthread_mutex_unlock(&sv->tab_mu);
    return found;
}

/* Penghitung egress datagram satu sesi (log server / tes):
 * datagram utuh terkirim ke tujuan, tujuan terblokir dibuang
 * (datagram + relay), dibuang rate-limit (datagram utuh/byte +
 * fragmen + relay). Pointer keluaran boleh NULL. */
int dnstt_server_dgram_egress_stats(dnstt_server *sv, const uint8_t cid[8],
                                    uint64_t *sent_out,
                                    uint64_t *blocked_out,
                                    uint64_t *rate_out) {
    if (!sv || !cid) return -1;
    int found = -1;
    pthread_mutex_lock(&sv->tab_mu);
    for (srv_session *ss = sv->sessions; ss; ss = ss->next) {
        if (memcmp(ss->cid, cid, 8) == 0 && ss->dgram_ready) {
            uint64_t blocked = 0, rate_e = 0, rate_f = 0;
            dnstt_udp_rate_stats(&ss->egress_rate, &blocked, &rate_e);
            dnstt_udp_rate_stats(&ss->frag_rate, NULL, &rate_f);
            if (sent_out) *sent_out = __atomic_load_n(&ss->dgram_sent, __ATOMIC_RELAXED);
            if (blocked_out) *blocked_out = blocked;
            if (rate_out) *rate_out = rate_e + rate_f;
            found = 0;
            break;
        }
    }
    pthread_mutex_unlock(&sv->tab_mu);
    return found;
}

void dnstt_server_free(dnstt_server *sv) {
    if (!sv) return;
    sv->dead = 1;
    pthread_join(sv->send_thread, NULL);
    pthread_join(sv->reaper_thread, NULL);
    /* bunuh semua sesi (thread sesi membebaskan dirinya) */
    for (;;) {
        pthread_mutex_lock(&sv->tab_mu);
        srv_session *ss = sv->sessions;
        pthread_mutex_unlock(&sv->tab_mu);
        if (!ss) break;
        session_kill(sv, ss);
        struct timespec ts = { 0, 20 * 1000 * 1000 };
        nanosleep(&ts, NULL);
    }
    /* Semua thread server sudah mati & sesi dibunuh: bebaskan antrean
     * downstream + record sisa (versi lama bocor semuanya di sini). */
    while (sv->queues) {
        cid_queue *q = sv->queues; sv->queues = q->next;
        while (q->head) { pkt_node *n = q->head; q->head = n->next; free(n->data); free(n); }
        free(q->stash); free(q);
    }
    /* Antrean downstream datagram (di bawah dg_mu — thread penerima
     * sudah mati bersama sesi, tapi purge trampoline bisa saja masih
     * berjalan; kunci menjaga keduanya tetap serial). */
    pthread_mutex_lock(&sv->dg_mu);
    while (sv->dgram_queues) {
        dgram_queue *q = sv->dgram_queues; sv->dgram_queues = q->next;
        while (q->head) { dgram_node *n = q->head; q->head = n->next; free(n->data); free(n); }
        free(q->stash); free(q);
    }
    pthread_mutex_unlock(&sv->dg_mu);
    while (sv->rq_head) { record *r = sv->rq_head; sv->rq_head = r->next; free(r); }
    pthread_mutex_destroy(&sv->tab_mu);
    pthread_mutex_destroy(&sv->dq_mu);
    pthread_mutex_destroy(&sv->dg_mu);
    pthread_mutex_destroy(&sv->rq_mu);
    free(sv);
}
