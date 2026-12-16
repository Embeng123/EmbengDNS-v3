#ifndef DNSTT_ENET_H
#define DNSTT_ENET_H
#include <stddef.h>
#include <stdint.h>
/* ENet + adaptive pacer pengganti KCP+enet (v3, 2026-12-15).
 *
 * TCP: satu kanal ENet reliable-ordered per aliran (maks 64),
 * paket ENet dienkripsi PSK per paket, dibawa query DNS yang sama
 * seperti paket KCP dulu (conv 4B + tipe 1B + body). Pacer token
 * bucket adaptif menggerbang laju query keluar (AIMD loss+RTT,
 * bukan Brutal) supaya resolver operator tidak rate-limit.
 * UDP aplikasi TIDAK lewat sini: tetap datagram murni .d0.
 * Fallback relay UDP = satu aliran TCP biasa di kanal ENet.
 *
 * API aliran meniru enet lama (open/accept/read/write/close)
 * supaya pemanggil (main/server/relay) tidak berubah perilaku. */
#define DNSTT_ENET_MAX_STREAMS 64
typedef struct dnstt_enet_session dnstt_enet_session;
typedef struct dnstt_enet_stream dnstt_enet_stream;
typedef int (*dnstt_enet_output_fn)(const uint8_t *pkt, size_t len, void *user);
/* Output batch client: beberapa paket wire yang sudah antre
 * dikirim sebagai satu query DNS (coalescing upstream). */
typedef int (*dnstt_enet_batch_output_fn)(const uint8_t *const *pkts,
                                          const size_t *lens, size_t count,
                                          void *user);
/* Buat endpoint (host ENet + thread servis). mtu = budget paket
 * wire per query (seperti MTU KCP dulu); MTU ENet = mtu - overhead
 * conv/tipe/counter/tag. is_server: host menerima peer. */
dnstt_enet_session *dnstt_enet_new(uint32_t conv, int mtu, int is_server,
                                   dnstt_enet_output_fn out, void *user);
/* Beri makan satu paket wire dari lapisan DNS (conv sudah cocok
 * atau belum diperiksa pemanggil). 0 = diterima. Thread-safe. */
int dnstt_enet_input(dnstt_enet_session *s, const uint8_t *pkt, size_t len);
/* Handshake PSK + koneksi ENet (blocking). deadline_ms = jam
 * monotonik absolut (dnstt_now_ms), 0 = tanpa batas (server
 * memakai batas handshake). dgram_key_out boleh NULL.
 * 0 ok, -1 gagal/timeout. Sekali panggil. */
int dnstt_enet_handshake(dnstt_enet_session *s, const uint8_t psk[32],
                         uint32_t deadline_ms, uint8_t dgram_key_out[32]);
/* Seperti handshake, tapi on_key dipanggil begitu kunci datagram
 * siap (server: hello diproses, SEBELUM koneksi ENet selesai) —
 * server memasang cipher datagram di situ supaya query .d0. yang
 * datang sangat awal tidak ditolak sebagai CID tak dikenal. */
typedef void (*dnstt_enet_key_cb)(const uint8_t dgram_key[32], void *ctx);
int dnstt_enet_handshake_cb(dnstt_enet_session *s, const uint8_t psk[32],
                            uint32_t deadline_ms, uint8_t dgram_key_out[32],
                            dnstt_enet_key_cb on_key, void *cb_ctx);
dnstt_enet_stream *dnstt_enet_open_stream(dnstt_enet_session *s);
dnstt_enet_stream *dnstt_enet_accept_stream(dnstt_enet_session *s);
int dnstt_enet_write(dnstt_enet_stream *st, const uint8_t *buf, size_t len);
int dnstt_enet_write_try_all(dnstt_enet_stream *st, const uint8_t *buf, size_t len);
long dnstt_enet_read(dnstt_enet_stream *st, uint8_t *buf, size_t len);
long dnstt_enet_read_some(dnstt_enet_stream *st, uint8_t *buf, size_t cap);
long dnstt_enet_read_some_timeout(dnstt_enet_stream *st, uint8_t *buf, size_t cap, int timeout_ms);
int dnstt_enet_close_stream(dnstt_enet_stream *st);
/* Handle menangkap generasi slot; retain per thread pemakai,
 * release saat thread selesai. Slot tidak dipakai ulang selama
 * handle hidup (anti ABA stream lama mencuri/menutup stream baru). */
dnstt_enet_stream *dnstt_enet_stream_retain(dnstt_enet_stream *st);
void dnstt_enet_stream_release(dnstt_enet_stream *st);
uint32_t dnstt_enet_stream_id(const dnstt_enet_stream *st);
/* Tandai mati + bangunkan semua pembaca/penulis (tanpa bebaskan). */
void dnstt_enet_kill(dnstt_enet_session *s);
void dnstt_enet_session_free(dnstt_enet_session *s);
void dnstt_enet_stats(dnstt_enet_session *s, uint32_t *unacked, uint32_t *retrans,
                      uint32_t *queued_bytes);
/* Pacer: pengali plafon QPS (flag -w 1/2/4, global proses). */
int dnstt_enet_set_pace_mult(int mult);
/* Jumlah tunnel client (1-7): menskalakan plafon pacer bersama. */
int dnstt_enet_set_tunnel_count(int n);
/* Byte payload downstream per respons DNS mode+EDNS saat ini;
 * dipakai menghitung window ENet (BDP). */
void dnstt_enet_set_response_budget(dnstt_enet_session *s, int bytes);
/* Naikkan MTU wire sesi (promosi mode server a->aaaa dst: sesi lahir
 * mode A dari duplikat resolver, MTU awalnya dikunci kapasitas A).
 * Hanya menaikkan; penurunan diabaikan supaya paket yang sudah
 * terfragmentasi dengan MTU besar tidak pecah di tengah jalan. */
void dnstt_enet_set_mtu(dnstt_enet_session *s, int mtu);
/* 1 = peer ENet sudah terhubung (handshake selesai). */
int dnstt_enet_is_connected(dnstt_enet_session *s);
/* Pasang output batch client. max_unit_bytes = anggaran total
 * sum(1+len) per query. Tanpa batch, perilaku lama satu paket
 * per output. Panggil sebelum handshake/mode berubah. */
void dnstt_enet_set_batch_output(dnstt_enet_session *s,
                                 dnstt_enet_batch_output_fn fn,
                                 size_t max_unit_bytes);
/* Kirim satu batch yang sudah antre untuk poll client.
 * consume_token=1 memakai satu token pacer bila terhubung.
 * Return 1 terkirim, 0 antrean kosong, -1 kirim gagal,
 * -2 token pacer belum tersedia. */
int dnstt_enet_flush_queued(dnstt_enet_session *s, int consume_token);
/* Gerbang poll kosong client: 1 = boleh kirim poll sekarang. */
int dnstt_enet_pace_poll(dnstt_enet_session *s);
/* QPS pacer bersama client saat ini (0 di server). */
double dnstt_enet_pace_qps(dnstt_enet_session *s);
double dnstt_enet_pace_rtt_ewma(dnstt_enet_session *s);
/* Lapor hasil query: rtt_ms >=0 dibalas, -1 hilang. */
void dnstt_enet_pace_result(dnstt_enet_session *s, int rtt_ms);
/* Resolver membalas REFUSED (rate-limiter): potong QPS + cooldown. */
void dnstt_enet_pace_refused(dnstt_enet_session *s);
uint32_t dnstt_now_ms(void);
/* MTU wire dari domain (anggaran qname), sama rumus KCP dulu. */
int dnstt_enet_mtu_for_domain(const char *domain);
#endif
