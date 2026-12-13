#ifndef DNSTT_UDP_RELAY_H
#define DNSTT_UDP_RELAY_H
#include <stddef.h>
#include <stdint.h>
#include <pthread.h>
#include <netinet/in.h>
#include "dnstt_smux.h"
/* Relay UDP v2 (EmbengDNS v3): satu smux stream khusus membawa
 * datagram UDP bolak-balik lewat terowongan DNS.
 *
 * Kontrak antarmuka (dipakai engine C + aplikasi Kotlin, JANGAN diubah
 * tanpa mengubah keduanya):
 * - Engine mendengarkan UDP di 127.0.0.1:18081.
 * - Aplikasi -> engine, datagram UDP:
 *     [IP tujuan IPv4 4 byte BE][port tujuan 2 byte BE][payload...]
 *   (tanpa field panjang; panjang payload = panjang datagram - 6).
 * - Engine -> aplikasi, datagram balasan:
 *     [IP sumber IPv4 4 byte BE][port sumber 2 byte BE][payload...]
 *   dikirim balik ke alamat/port sumber UDP aplikasi yang mengirim.
 * - Di dalam terowongan (smux stream), framing WAJIB pakai panjang:
 *     [IP 4B BE][port 2B BE][panjang payload 2B BE][payload]
 *   Arah client->server pakai IP/port TUJUAN, arah server->client
 *   pakai IP/port SUMBER.
 * - Satu smux stream khusus per sesi untuk relay UDP; stream itu
 *   adalah stream PERTAMA yang dibuka client sesudah handshake, dan
 *   5 byte pertamanya adalah magic di bawah (penanda + verifikasi).
 * - IPv4 saja. IPv6 tidak bisa diungkapkan format ini (IP cuma 4 byte)
 *   dan sengaja tidak didukung: server/client menolaknya dengan jelas
 *   (datagram aplikasi selalu IPv4; soket relay AF_INET).
 *
 * Batas ukuran: payload datagram maks DNSTT_UDP_RELAY_MAX_PAYLOAD.
 * Datagram yang lebih besar DIBUANG (bukan dipotong): memotong merusak
 * isi (mis. jawaban DNS jadi tak valid) sementara membuang = paket
 * hilang biasa, yang sudah ditangani retransmit di lapisan atas.
 * Frame dengan panjang > batas di dalam stream dianggap stream rusak
 * dan stream DITUTUP (jangan coba resync — batas datagram hilang). */
#define DNSTT_UDP_RELAY_PORT 18081
#define DNSTT_UDP_RELAY_MAGIC_LEN 5
#define DNSTT_UDP_RELAY_FRAME_HDR 8
#define DNSTT_UDP_RELAY_MAX_PAYLOAD 16384
/* Batas satu panggilan tulis relay ke smux (bukan batas datagram:
 * datagram sampai 16384 tetap utuh, hanya ditulis bertahap).
 * Frame balasan DNS yang besar (s.d. 16 KB) bila ditulis sekaligus
 * menahan jalur tulis lama saat terowongan macet; dipotong 4096 byte
 * (batas jawaban DNS EDNS yang umum) supaya frame stream lain bisa
 * menyela di antara potongan. Datagram biasa (<512-1400 byte) hanya
 * satu potongan, tidak terpengaruh. Format frame TIDAK berubah. */
#define DNSTT_UDP_RELAY_WRITE_CHUNK 4096
/* Magic + versi stream relay: 'E','M','B','U', 0x01. Versi naik bila
 * format frame berubah; server menolak versi yang tidak dikenal. */
extern const uint8_t dnstt_udp_relay_magic[DNSTT_UDP_RELAY_MAGIC_LEN];
/* 1 bila buf (len byte) == magic persis, 0 bila bukan. */
int dnstt_udp_relay_magic_is(const uint8_t *buf, size_t len);

/* ---------- datagram aplikasi <-> (ip, port, payload) ---------- */
/* Parse datagram aplikasi [IP 4B][port 2B][payload]. Isi ip/port +
 * pointer+panjang payload (menunjuk ke dalam dgram, tanpa salin).
 * Return 0 ok, -1 bila dgram < 6 byte (bukan datagram relay). */
int dnstt_udp_app_parse(const uint8_t *dgram, size_t len,
                        uint8_t ip[4], uint16_t *port,
                        const uint8_t **payload, size_t *payload_len);
/* Bangun datagram aplikasi. Return panjang total atau -1 bila
 * cap < 6 + payload_len atau payload_len > MAX_PAYLOAD. */
long dnstt_udp_app_build(const uint8_t ip[4], uint16_t port,
                         const uint8_t *payload, size_t payload_len,
                         uint8_t *out, size_t cap);

/* ---------- frame stream <-> (ip, port, payload) ---------- */
/* Bangun satu frame [IP][port][len][payload]. Return panjang total
 * (8 + payload_len) atau -1 bila cap kurang / payload > MAX_PAYLOAD. */
long dnstt_udp_frame_encode(const uint8_t ip[4], uint16_t port,
                            const uint8_t *payload, size_t payload_len,
                            uint8_t *out, size_t cap);
/* Periksa + bongkar header frame 8 byte. Isi ip/port/payload_len.
 * Return 0 ok, -1 bila payload_len > MAX_PAYLOAD (frame rusak). */
int dnstt_udp_frame_decode_hdr(const uint8_t hdr[8],
                               uint8_t ip[4], uint16_t *port,
                               uint16_t *payload_len);

/* ---------- peta pengirim (client): tujuan -> pengirim aplikasi ---------- */
/* Balasan UDP harus kembali ke aplikasi yang mengirim query-nya.
 * Satu aplikasi bisa mengirim ke banyak tujuan dari satu soket, jadi
 * engine mengingat (IP tujuan, port tujuan) -> sockaddr pengirim
 * terakhir. Tabel kecil (64 entri, timpa paling lama bila penuh):
 * cukup untuk DNS (satu resolver) + beberapa tujuan lain. */
#define DNSTT_UDP_PEER_MAP_SIZE 64
typedef struct {
    uint8_t ip[4];
    uint16_t port;
    struct sockaddr_in sender;
    int used;
} dnstt_udp_peer_entry;
typedef struct {
    dnstt_udp_peer_entry e[DNSTT_UDP_PEER_MAP_SIZE];
    int next_victim;   /* korban timpa berikutnya bila penuh */
} dnstt_udp_peer_map;
void dnstt_udp_peer_map_init(dnstt_udp_peer_map *m);
/* Catat/ubah pengirim untuk tujuan (ip, port). */
void dnstt_udp_peer_map_put(dnstt_udp_peer_map *m,
                            const uint8_t ip[4], uint16_t port,
                            const struct sockaddr_in *sender);
/* Cari pengirim untuk (ip, port) balasan. Return 0 + *sender terisi,
 * -1 bila tidak ada (balasan tak diminta / pengirim sudah lupa). */
int dnstt_udp_peer_map_get(dnstt_udp_peer_map *m,
                           const uint8_t ip[4], uint16_t port,
                           struct sockaddr_in *sender);

/* ---------- transport UDP abstrak (dipakai pompa relay) ---------- */
/* send: kirim payload ke (ip, port). 0 = terkirim, -1 = dibuang
 *   (tujuan tak terjangkau / pengirim tak dikenal — pompa tetap jalan).
 * recv: tunggu satu payload, maks timeout_ms. Return 1 = datagram
 *   diterima (*out_len terisi, BOLEH 0 = datagram kosong), 0 = timeout,
 *   <0 = ditutup/error (pompa harus berhenti). TIDAK PERNAH menulis
 *   > cap byte. (Return 1/0/-1, bukan panjang: datagram kosong
 *   panjang 0 harus bisa dibedakan dari timeout.)
 * close: bangunkan recv yang sedang menunggu (pompa selesai).
 * destroy: bebaskan ctx (dipanggil pemanggil sesudah serve kembali). */
typedef struct dnstt_udp_transport dnstt_udp_transport;
struct dnstt_udp_transport {
    void *ctx;
    int (*send)(void *ctx, const uint8_t ip[4], uint16_t port,
                const uint8_t *payload, size_t len);
    int (*recv)(void *ctx, uint8_t ip[4], uint16_t *port,
                uint8_t *payload, size_t cap, size_t *out_len,
                int timeout_ms);
    void (*close)(void *ctx);
    void (*destroy)(void *ctx);
};
/* Transport soket UDP beneran (sisi server): satu soket tak terikat,
 * sendto ke tujuan, recvfrom balasan. */
dnstt_udp_transport *dnstt_udp_socket_transport_new(void);
/* Transport soket aplikasi (sisi client/engine): fd UDP yang sudah
 * di-bind di 127.0.0.1:18081. recv mem-parse datagram aplikasi
 * (mencatat pengirim di peta), send membungkus balasan jadi datagram
 * aplikasi ke pengirim yang tercatat. Mengambil alih fd (ditutup
 * di destroy). */
dnstt_udp_transport *dnstt_udp_app_transport_new(int udp_fd);
void dnstt_udp_transport_destroy(dnstt_udp_transport *tp);

/* ---------- pompa relay: smux stream <-> transport UDP ---------- */
/* Kirim SATU frame relay [IP][port][len][payload] ke stream (dipakai
 * pompa datagram untuk fallback per-tujuan / fallback 443).
 * Tulis bertahap
 * 4096 byte seperti relay_write_chunked (jalur tulis smux yang sama
 * dengan pompa relay lama). 0 ok, -1 bila payload > batas / alokasi
 * gagal / tulis gagal di tengah jalan. Pemanggil tidak perlu
 * memegang kunci apa pun: dnstt_smux_write sudah aman multi-thread. */
int dnstt_udp_relay_send_frame(dnstt_smux_stream *st, const uint8_t ip[4], uint16_t port,
                               const uint8_t *payload, size_t len);
/* Seperti send_frame, tapi TIDAK PERNAH menunggu: frame dikirim utuh
 * dalam satu panggilan dnstt_smux_write_try_all (frame relay maks
 * 6+16384 byte < MAX_FRAME 32768, jadi tidak perlu dipotong
 * bertahap). Return 0 = frame terantre utuh, -1 = frame TIDAK
 * dikirim sama sekali (window/antrean penuh, sesi/stream mati, atau
 * payload > batas). Dipakai pompa datagram (fallback relay):
 * relay yang macet tidak boleh menahan pompa — datagram itu dibuang
 * dan pompa lanjut. Sisi server (udp_to_stream_main) TETAP memakai
 * send_frame yang menunggu, supaya relay server tidak mati hanya
 * karena window penuh sesaat. */
int dnstt_udp_relay_send_frame_try(dnstt_smux_stream *st, const uint8_t ip[4], uint16_t port,
                                   const uint8_t *payload, size_t len);
/* Jalankan relay sampai stream ditutup (FIN/error) atau transport
 * mati. Dua arah jalan bersamaan (thread bantu untuk UDP -> stream).
 * up/down (boleh NULL) dihitung atomik: byte payload client->server
 * (up) dan server->client (down), TANPA header frame 8 byte.
 * Return 0 bila stream selesai normal, -1 bila thread bantu gagal
 * dibuat (relay tidak jalan). Pemanggil menutup stream sesudahnya. */
int dnstt_udp_relay_serve(dnstt_smux_stream *st,
                          const dnstt_udp_transport *udp,
                          uint64_t *up, uint64_t *down);

/* ---------- kebijakan egress UDP (tahap 2 semua-UDP) ----------
 * Satu definisi dipakai client (buang di pompa sebelum masuk
 * terowongan), server jalur datagram, server jalur relay, dan
 * transport soket server sebagai lapis terakhir — jadi fallback
 * datagram->relay TIDAK bisa mengalahkan blokir/rate-limit.
 * Format tujuan di seluruh jalur ini IPv4 4 byte (AF_INET), jadi
 * IPv4-mapped IPv6 tidak bisa diungkapkan di sini; bila format
 * suatu hari membawa IPv6, alamat mapped wajib dinormalisasi ke
 * IPv4-nya dulu lalu diperiksa fungsi yang sama.
 * 1 bila tujuan TIDAK boleh dikirimi UDP egress: port 0, atau IP
 * bukan unicast publik global (0/8, 10/8, 100.64/10 CGNAT, 127/8,
 * 169.254/16 link-local, 172.16/12, 192.0.0/24, 192.0.2/24,
 * 192.88.99/24, 192.168/16, 198.18/15, 198.51.100/24,
 * 203.0.113/24, 224/4 multicast, 240/4 reserved termasuk
 * 255.255.255.255). */
int dnstt_udp_dst_blocked(const uint8_t ip[4], uint16_t port);

/* Token bucket per sesi server (datagram utuh + byte, atau
 * fragmen saja bila byte_rate=0). Angka produksi di bawah dipilih
 * di atas kebutuhan sah satu HP lewat terowongan DNS (suara
 * ~50 pps, ACK QUIC ~100 pps, game 30-60 pps) supaya tidak
 * mematikan QUIC/voice, tapi tetap memotong banjir UDP dari satu
 * sesi: 300 datagram/dtk (burst 450), 256 KiB/dtk (burst
 * 512 KiB); fragmen terdekripsi 2000/dtk (burst 3000, di atas
 * plafon in-flight 128 / RTT terowongan). Bucket yang sama
 * dipakai jalur datagram DAN relay satu sesi, jadi pindah jalur
 * tidak menggandakan jatah. Counter hanya dibaca log server. */
#define DNSTT_UDP_RATE_PKT_PER_SEC 300
#define DNSTT_UDP_RATE_PKT_BURST 450
#define DNSTT_UDP_RATE_BYTE_PER_SEC 262144
#define DNSTT_UDP_RATE_BYTE_BURST 524288
#define DNSTT_UDP_RATE_FRAG_PER_SEC 2000
#define DNSTT_UDP_RATE_FRAG_BURST 3000
typedef struct {
    pthread_mutex_t mu;
    uint32_t pkt_rate, pkt_burst, byte_rate, byte_burst;
    int64_t pkt_milli, byte_milli;   /* token x1000 */
    uint32_t last_ms;
    int started;
    uint64_t blocked;       /* tujuan terblokir yang dibuang */
    uint64_t rate_dropped;  /* dibuang token bucket */
} dnstt_udp_rate;
void dnstt_udp_rate_init(dnstt_udp_rate *r, uint32_t pkt_rate,
                         uint32_t pkt_burst, uint32_t byte_rate,
                         uint32_t byte_burst);
void dnstt_udp_rate_destroy(dnstt_udp_rate *r);
/* 1 bila boleh kirim (token paket + byte dipotong), 0 bila
 * dibuang (rate_dropped naik). now_ms monotonik (dnstt_now_ms). */
int dnstt_udp_rate_allow(dnstt_udp_rate *r, size_t bytes, uint32_t now_ms);
void dnstt_udp_rate_blocked_inc(dnstt_udp_rate *r);
void dnstt_udp_rate_stats(dnstt_udp_rate *r, uint64_t *blocked_out,
                          uint64_t *rate_dropped_out);
/* Seperti dnstt_udp_relay_serve, tapi egress memakai bucket
 * bersama sesi (blokir tujuan + rate-limit yang sama dengan
 * jalur datagram). bucket NULL = bucket lokal bawaan. */
int dnstt_udp_relay_serve_rate(dnstt_smux_stream *st,
                               const dnstt_udp_transport *udp,
                               uint64_t *up, uint64_t *down,
                               dnstt_udp_rate *bucket);
#endif
