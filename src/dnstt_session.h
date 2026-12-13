#ifndef DNSTT_SESSION_H
#define DNSTT_SESSION_H
#include <stddef.h>
#include <stdint.h>
#include "dnstt_kcp_stream.h"
#include "dnstt_noise.h"
#include "dnstt_smux.h"
/* Transport DNS: mengirim 1 wire query & menerima 1 wire response.
 * recv_wire: >0 panjang, 0 timeout, <0 error. */
typedef struct {
    void *ctx;
    int (*send_wire)(void *ctx, const uint8_t *wire, size_t len);
    int (*recv_wire)(void *ctx, uint8_t *wire, size_t cap, int timeout_ms);
} dnstt_dns_transport;
typedef struct dnstt_session dnstt_session;
/* Buat sesi client DNSTT: DNS transport + KCP. Belum handshake.
 * mtu < 0 = hitung otomatis dari domain. */
dnstt_session *dnstt_session_new(const dnstt_dns_transport *tp, const char *domain, int mtu);
/* Pilih mode record modif HC (default DNSTT_MODE_TXT = DNSTT ori).
 * Panggil sebelum dnstt_session_connect. */
#include "dnstt_dns.h"
void dnstt_session_set_mode(dnstt_session *s, dnstt_mode mode);
/* ===== EDNS 4096 + fallback (kecepatan v1, 2026-12-10) =====
 * Ukuran EDNS yang diiklankan sesi di OPT query (default 4096).
 * set_edns menjepit ke [512, 4096]; panggil sebelum connect.
 * Bila 4096 tidak dijawab, sesi otomatis turun ke 1400 (fallback). */
void dnstt_session_set_edns(dnstt_session *s, int edns_size);
int dnstt_session_edns(dnstt_session *s);
/* Keputusan fallback EDNS (pure, buat test): 1 = turun 4096 -> 1400.
 * probe_ms = berapa lama menunggu jawaban valid sejak sesi dibuat. */
int dnstt_edns_should_fallback(int edns_size, int got_valid,
                               uint32_t start_ms, uint32_t now_ms, uint32_t probe_ms);
/* Observabilitas buat test: jumlah query berjalan (in-flight) tertinggi
 * yang tercatat selama sesi. Extra polls yang bekerja menaikkan angka
 * ini jauh di atas 1. */
int dnstt_session_max_in_flight(dnstt_session *s);
/* Handshake Noise (blocking) lalu buka sesi smux. Sekali panggil. */
dnstt_smux_session *dnstt_session_connect(dnstt_session *s, const uint8_t server_pubkey[32]);
/* Sama, tapi handshake dibatasi timeout_ms (0 = tanpa batas). Dipakai
 * auto-trial dan mode manual: handshake yang lewat batas dianggap gagal
 * supaya percobaan berikutnya bisa jalan. */
dnstt_smux_session *dnstt_session_connect_timeout(dnstt_session *s, const uint8_t server_pubkey[32], uint32_t timeout_ms);
/* Apakah sudah ada jawaban DNS yang masuk sejak sesi dibuat? Dipakai
 * auto-trial untuk membedakan "server diam" (tipe diblokir) dari
 * "server menjawab tapi handshake gagal" (kemungkinan pubkey/domain
 * salah — trial berhenti, bukan lanjut ke tipe berikut). */
int dnstt_session_got_response(dnstt_session *s);
/* Auto-trial ala Tomato Tunnel: coba mode-mode dalam `order` berurutan
 * (tiap percobaan = sesi baru dengan ClientID/conv baru, diberi waktu
 * trial_ms untuk menyelesaikan handshake Noise).
 * Berhasil -> sesi yang masih hidup (pemilik wajib dnstt_session_free)
 * dan smux-nya lewat smux_out, mode yang menang lewat mode_out.
 * Gagal semua -> NULL. Bila server sempat menjawab tapi handshake
 * gagal, *stopped_early = 1 dan trial berhenti (tidak lanjut ke tipe
 * berikut). Parameter mode_out/smux_out/stopped_early boleh NULL. */
dnstt_session *dnstt_session_connect_auto(const dnstt_dns_transport *tp, const char *domain,
    const uint8_t server_pubkey[32], const dnstt_mode *order, int norder,
    uint32_t trial_ms, dnstt_mode *mode_out, dnstt_smux_session **smux_out,
    int *stopped_early);
/* ===== Jalur datagram murni v2 (tanpa stream smux/KCP) =====
 * Datagram UDP aplikasi (format 18081, lihat dnstt_udp_relay.h)
 * dibawa langsung sebagai query DNS bermarker "d0", difragmentasi
 * + AEAD (dnstt_dgram.h), tanpa lewat stream TCP. Satu sesi = satu
 * jalur datagram; pompa menempel ke sesi itu saja (bukan 2 sesi).
 * Tanpa handshake datagram: kunci diturunkan dari handshake Noise
 * saat connect; datagram pertama langsung mengalir sesudah sesi up.
 * Fragmen satu datagram dikirim SERENTAK (burst) dalam satu sesi,
 * dibatasi cap in-flight yang sama dengan KCP; bila headroom tidak
 * cukup, datagram dibuang UTUH (bukan setengah) — lihat
 * session_send_dgram_burst di dnstt_session.c. */
#include "dnstt_dgram.h"
/* IO datagram aplikasi (dipakai pompa): recv 1 = datagram diterima
 * (*len_out terisi, sender = alamat/port sumber aplikasi), 0 =
 * timeout, <0 = ditutup (pompa berhenti). send 0 = terkirim.
 * close (boleh NULL) membangunkan recv yang sedang menunggu.
 * wake (boleh NULL): bangunkan recv yang sedang menunggu TANPA
 * menutup — recv kembali 0 (seolah timeout) supaya pompa segera
 * memeriksa bendera jemput instan (Aturan 2). Dipanggil recv_main
 * sesudah respons datagram berisi data; tanpa wake, pompa baru
 * bangun saat timeout recv (200 ms).
 * Pemilik fd/ctx harus hidup selama sesi (pompa tidak memilikinya). */
typedef struct {
    void *ctx;
    int (*recv)(void *ctx, uint8_t *buf, size_t cap, size_t *len_out,
                struct sockaddr_in *sender, int timeout_ms);
    int (*send)(void *ctx, const struct sockaddr_in *dst,
                const uint8_t *buf, size_t len);
    void (*close)(void *ctx);
    void (*wake)(void *ctx);
} dnstt_dgram_app_io;
/* 1 bila kunci datagram siap (handshake Noise memberi kunci),
 * 0 bila tidak (jalur datagram mati, TCP tetap jalan). */
int dnstt_session_dgram_ready(dnstt_session *s);
/* Salin kunci datagram sesi (buat tes/diagnostik). 0 ok, -1 bila
 * jalur datagram tidak siap. */
int dnstt_session_dgram_key(dnstt_session *s, uint8_t out32[32]);
/* Nyalakan pompa datagram di sesi ini (sekali saja; thread dibuat
 * di sini, di-join di dnstt_session_free). 0 ok, -1 bila jalur
 * datagram tidak siap / io tidak lengkap / pompa sudah jalan. */
int dnstt_session_start_dgram_pump(dnstt_session *s, const dnstt_dgram_app_io *io);
/* Statistik pompa datagram (diagnosa #63): poll terkirim, datagram
 * aplikasi diterima, recv gagal EINTR (di-retry), 1 bila thread
 * pompa sudah keluar, errno saat keluar (0 = sesi mati normal).
 * 0 ok, -1 bila sesi NULL. Parameter keluaran boleh NULL. */
int dnstt_session_dgram_pump_stats(dnstt_session *s, uint64_t *polls_out, uint64_t *rx_out,
                                   uint64_t *eintr_out, int *exited_out, int *exit_errno_out);
/* Rincian datagram yang dibuang pompa (diagnosa #65-LOG2): parse gagal,
 * oversize (> maks / anggaran 0 / fragmen > 255), burst gagal headroom,
 * enkripsi gagal / malloc gagal, jalur belum siap. 0 ok, -1 bila sesi
 * NULL. Parameter keluaran boleh NULL. */
int dnstt_session_dgram_drop_stats(dnstt_session *s, uint64_t *parse_out, uint64_t *oversize_out,
                                   uint64_t *burst_out, uint64_t *encrypt_out, uint64_t *notready_out);
/* Rincian datagram downstream yang dibuang di HP (diagnosa #66):
 * reassembly kedaluwarsa / slot penuh / pengirim tak dikenal /
 * lain (tidak-konsisten + semua -1 reassembly lain). 0 ok, -1 bila
 * sesi NULL. Parameter keluaran boleh NULL. */
int dnstt_session_dgram_down_drop_stats(dnstt_session *s, uint64_t *expired_out, uint64_t *noslot_out,
                                        uint64_t *peer_out, uint64_t *other_out);
/* Counter kelas khusus (diterima pompa / gugur burst / belum siap),
 * buat tes; di lapangan dilaporkan ke log server, bukan ke layar. */
int dnstt_session_dgram_cls_stats(dnstt_session *s, uint64_t *rx_out,
                                  uint64_t *burst_out, uint64_t *notready_out);
/* Batas in-flight burst datagram: prio=1 boleh cap penuh, prio=0
 * cap dikurangi cadangan khusus burst prioritas. Fungsi murni. */
int dnstt_dgram_burst_limit(int cap, int prio);
/* ===== tahap 2 semua-UDP + fallback relay =====
 * Pasang stream relay (sudah dibuka + magic terkirim oleh pemanggil,
 * HARUS stream pertama sesi) ke sesi ini. Semua UDP aplikasi ke
 * tujuan unicast publik (port berapa pun) lewat jalur datagram
 * murni; stream relay hanya untuk fallback: (1) global 443 bila
 * flag frame kontrol Kotlin ON, (2) otomatis per-tujuan IP:port
 * yang tidak membalas lewat datagram (>=4 datagram terkirim
 * dalam >=4 detik tanpa balasan utuh; hukuman relay 60 detik
 * naik 2x sampai 300 detik, lalu masa coba datagram lagi;
 * port 53 dikecualikan karena fallback DNS khusus Kotlin).
 * Tujuan private/loopback/link-local/multicast/reserved/port 0
 * dibuang di pompa dan tidak pernah memicu fallback. Balasan
 * relay dibaca thread baru (dibuat di sini, di-join di
 * dnstt_session_free) dan dirutekan ke aplikasi lewat peta peer
 * dengan app_port=0 sebagai penanda; balasan datagram memakai
 * app_port asli, jadi keduanya bisa dibedakan dan balasan
 * datagram telat tetap sampai. Sekali saja; pompa harus sudah
 * jalan (io.send dipakai thread balasan). 0 ok, -1 bila pompa
 * belum jalan / sudah terpasang / stream NULL. Bila stream relay
 * tutup, thread balasan berhenti bersih dan semua UDP tetap
 * lewat datagram (fallback tidak aktif). */
/* Counter fallback per-tujuan + tujuan terblokir (buat tes;
 * tidak tampil di UI/log layar). */
int dnstt_session_dgram_fb_stats(dnstt_session *s, uint64_t *events_out,
                                 uint64_t *relay_pkts_out,
                                 uint64_t *blocked_out);
int dnstt_session_attach_relay_stream(dnstt_session *s, dnstt_smux_stream *st);
/* 1 bila stream relay terpasang dan thread balasannya masih hidup,
 * 0 bila tidak terpasang / sudah mati. */
int dnstt_session_relay_alive(dnstt_session *s);
void dnstt_session_free(dnstt_session *s);
#endif
