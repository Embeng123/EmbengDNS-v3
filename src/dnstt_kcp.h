#pragma once
#include <stddef.h>
#include <stdint.h>
/* Tahap 2: KCP dengan setting persis DNSTT Go.
 *
 * Dari source Go (dnstt-client/main.go + kcp-go sess.go), terverifikasi:
 * - kcp.NewConn2(addr, nil, 0, 0, pconn): blockCrypt=nil, dataShards=0,
 *   parityShards=0 -> FEC mati (newFECEncoder(0,0) = nil), headerSize=0.
 *   Jadi di wire MURNI segmen KCP 24-byte, tanpa header tambahan.
 * - conv = uint32 acak (little-endian di wire, sama di ikcp.c).
 * - SetStreamMode(true)
 * - SetNoDelay(0, 0, 2, 1): di kcp-go, interval 0 diklamp jadi 10 ms,
 *   jadi padanan C-nya ikcp_nodelay(kcp, 0, 10, 2, 1) (nc=1: cwnd mati).
 *   resend 2 = fast retransmit (dulu 0; diubah 2026-12-09 karena ping
 *   bengkak 14 detik di jalur operator yang banyak kehilangan paket).
 * - SetWindowSize(64, 64) di Go ori (turbotunnel.QueueSize/2 = 128/2);
 *   kita TIDAK ikut angka itu — jendela kita diatur dnstt_kcp_set_window
 *   di bawah (bawaan 512, lihat dnstt_kcp.c).
 * - SetMtu(mtu dari dnstt_kcp_mtu_for_domain)
 * - Header segmen ikcp.c: OVERHEAD=24, CMD_PUSH=81, ACK=82, WASK=83,
 *   WINS=84 — sama persis dengan kcp-go.
 */

typedef int (*dnstt_kcp_output_fn)(const uint8_t *pkt, size_t len, void *user);

typedef struct dnstt_kcp dnstt_kcp;

/* Hitung MTU persis dnsNameCapacity() Go:
 * cap = (254 - sum(len(label)+1)) * 63/64 * 5/8 ; mtu = cap - 8 - 1 - 3 - 1.
 * Contoh terverifikasi: "t.example.com" -> 134 (sama dengan log client Go).
 * Mengembalikan -1 jika mtu < 80 (domain terlalu panjang). */
int dnstt_kcp_mtu_for_domain(const char *domain);

/* Jendela kirim+terima KCP (segmen), global per proses: berlaku untuk
 * semua sesi/terowongan yang dibuat SESUDAHNYA. Hanya 512 (bawaan,
 * perilaku lama persis), 1024, atau 2048 yang diterima; nilai lain
 * ditolak (-1) dan nilai lama tidak berubah. Panggil sebelum sesi
 * dibuat (client: dari flag -w; server: maksimum 2048 — client yang
 * lebih kecil tetap menahan server lewat iklan rcv window-nya, karena
 * ikcp_flush membatasi pengiriman ke min(snd_wnd, rmt_wnd)). */
int  dnstt_kcp_set_window(int window);
int  dnstt_kcp_window(void);

dnstt_kcp *dnstt_kcp_new(uint32_t conv, int mtu, dnstt_kcp_output_fn out, void *user);
void dnstt_kcp_free(dnstt_kcp *s);
int  dnstt_kcp_send(dnstt_kcp *s, const uint8_t *buf, size_t len);   /* stream */
int  dnstt_kcp_recv(dnstt_kcp *s, uint8_t *buf, size_t cap);         /* <0 = belum ada */
int  dnstt_kcp_input(dnstt_kcp *s, const uint8_t *pkt, size_t len);  /* dari lapisan DNS */
void dnstt_kcp_update(dnstt_kcp *s, uint32_t now_ms);
void dnstt_kcp_flush(dnstt_kcp *s);  /* dorong output tertunda SEKARANG (tanpa nunggu update) */
uint32_t dnstt_now_ms(void); /* monotonic, buat loop update di client asli */
/* Statistik KCP (diagnostik, read-only, tanpa lock internal — pemanggil
 * yang butuh thread-safety mengunci dari luar, mis. dnstt_kcp_stream):
 * unacked = segmen terkirim belum ter-ack (snd_nxt - snd_una),
 * retrans = total segmen yang pernah dikirim ulang (kcp->xmit). */
void dnstt_kcp_stats(dnstt_kcp *s, uint32_t *unacked, uint32_t *retrans);
/* Segmen menunggu terkirim+ter-ack (snd_queue + snd_buf ikcp): ukuran
 * antrean kirim sebenarnya, buat backpressure ks_write. Beda dengan
 * unacked (hanya yang sudah terkirim): bila jendela lawan lebih kecil
 * dari jendela kita, segmen menumpuk di snd_queue dan unacked tidak
 * pernah mencapai jendela kita — gerbang unacked saja tidak akan
 * pernah menahan penulis. */
uint32_t dnstt_kcp_pending(dnstt_kcp *s);
