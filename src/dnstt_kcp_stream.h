#ifndef DNSTT_KCP_STREAM_H
#define DNSTT_KCP_STREAM_H
#include <stddef.h>
#include <stdint.h>
#include "dnstt_kcp.h"
#include "dnstt_noise.h" /* dnstt_io */
/* Endpoint KCP sebagai stream byte yang blocking (meniru kcp.Conn Go):
 * - Thread pompa: ikcp_update berkala + menguras ikcp_recv ke buffer.
 * - input(): beri makan paket dari lapisan bawah (DNS), thread-safe.
 * - io(): adapter dnstt_io (write_all = ikcp_send, read_exact = tunggu buffer).
 * Dipakai client (Tahap 5) dan server mini pada tes e2e. */
typedef struct dnstt_kcp_stream dnstt_kcp_stream;
dnstt_kcp_stream *dnstt_kcp_stream_new(uint32_t conv, int mtu, dnstt_kcp_output_fn out, void *user);
int dnstt_kcp_stream_input(dnstt_kcp_stream *ks, const uint8_t *pkt, size_t len);
dnstt_io dnstt_kcp_stream_io(dnstt_kcp_stream *ks);
void dnstt_kcp_stream_free(dnstt_kcp_stream *ks);
/* Tandai stream mati dan bangunkan semua pembaca/penulis — TANPA
 * membebaskan memori dan TANPA menunggu pompa. Dipakai saat sesi
 * dimatikan dari thread lain (reaper server): pembaca yang sedang
 * berada di ks_read harus dibangunkan supaya keluar, tapi memori
 * baru boleh dibebaskan oleh thread sesi sendiri setelah ia yakin
 * tidak ada lagi pembaca (lihat session_trampoline di server).
 * Membebaskan ks dari thread lain sementara pembaca masih di
 * dalamnya = use-after-free. */
void dnstt_kcp_stream_kill(dnstt_kcp_stream *ks);
/* Setelan batas waktu baca. deadline_ms = jam monotonik absolut
 * (dnstt_now_ms()); 0 = tanpa batas. Dipakai auto-trial: handshake yang
 * tidak selesai dalam batas waktu digagalkan supaya tipe berikutnya
 * bisa dicoba. */
void dnstt_kcp_stream_set_read_deadline(dnstt_kcp_stream *ks, uint32_t deadline_ms);
/* Statistik KCP (diagnostik, read-only): segmen terkirim belum ter-ack
 * dan total segmen retransmit. Aman dipanggil dari thread lain;
 * mengunci mu internal sesaat. */
void dnstt_kcp_stream_stats(dnstt_kcp_stream *ks, uint32_t *unacked, uint32_t *retrans);
#endif
