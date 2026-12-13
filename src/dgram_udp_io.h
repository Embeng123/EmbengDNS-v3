/* IO aplikasi nyata untuk pompa datagram (soket UDP 127.0.0.1:18081 +
 * pipa bangun). Dipisah dari main.c supaya bisa dites langsung
 * (tests/test_dgram_wake.c, tests/test_dgram_client.c bagian (wake));
 * perilaku produksi tidak berubah.
 *
 * Catatan gantungan wake-pipe (diagnosa #65-LOG2): dulu hanya ujung
 * tulis pipa yang non-blocking, dan kuras memakai
 * `while (read(...) > 0)` — begitu byte terakhir terkuras, read()
 * berikutnya menunggu selamanya (pipa tidak pernah EOF karena ujung
 * tulis dipegang proses yang sama) sehingga pompa MACET selamanya
 * ~1 detik sesudah Cek 1/3 lolos, di setiap sesi. Di sini KEDUA
 * ujung pipa non-blocking dan kuras hanya SEKALI baca — bangun tetap
 * membangunkan pompa, kuras tetap mengosongkan pipa, hanya tidak
 * pernah menggantung. */
#ifndef DGRAM_UDP_IO_H
#define DGRAM_UDP_IO_H
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include "dnstt_session.h"
#include "dnstt_udp_relay.h" /* DNSTT_UDP_RELAY_PORT */

#ifdef __cplusplus
extern "C" {
#endif

struct dgram_udp_ctx {
    int fd;                 /* soket UDP 127.0.0.1:18081 (bisa diganti tes
                               dengan socketpair — sandbox memblokir UDP) */
    int wake_rd, wake_wr;   /* pipa bangun: KEDUA ujung non-blocking */
    /* Error soket beruntun (diagnosa #63): satu POLLERR sesaat
     * (mis. ICMP port-unreachable dari balasan ke port aplikasi yang
     * sudah tutup) tidak boleh membunuh pompa — dihitung, dibersihkan,
     * pompa jalan terus. Mati hanya bila error berulang terus. */
    unsigned long pollerr_consec;
    unsigned long pollerr_total;
};

/* Buat konteks io: soket UDP 127.0.0.1:port (RCVBUF 1 MB, SO_REUSEADDR)
 * + pipa bangun (kedua ujung non-blocking). Gagal -> NULL + log.
 * Pemilik konteks adalah proses (tidak pernah dibebaskan di produksi);
 * dgram_udp_ctx_free ada untuk tes. */
struct dgram_udp_ctx *dgram_udp_ctx_new(uint16_t port);
void dgram_udp_ctx_free(struct dgram_udp_ctx *u);

/* Fungsi io dnstt_dgram_app_io: baca datagram aplikasi (1 = ada
 * datagram, 0 = tidak ada / bangun, -1 = fatal), kirim balasan,
 * bangunkan pompa. */
int dgram_udp_recv(void *ctx, uint8_t *buf, size_t cap, size_t *len_out,
                   struct sockaddr_in *sender, int timeout_ms);
int dgram_udp_send(void *ctx, const struct sockaddr_in *dst,
                   const uint8_t *buf, size_t len);
void dgram_udp_wake(void *ctx);

/* Nyalakan pompa datagram pada sesi terowongan hidup pertama.
 * Bila jalur datagram tidak siap -> jalan TCP-only (seperti
 * fallback relay dulu). */
void start_dgram_pump(dnstt_session *sess);

#ifdef __cplusplus
}
#endif
#endif
