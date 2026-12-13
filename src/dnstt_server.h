#ifndef DNSTT_SERVER_H
#define DNSTT_SERVER_H
#include <stddef.h>
#include <stdint.h>
#include "dnstt_dns.h"
#include "dnstt_udp_relay.h"
/* Inti embengdns-server (Tahap 8): porting dnstt-server Go.
 * Transport abstrak: input() menerima wire query mentah + token alamat
 * buram (<= 64 byte, disalin server); send_wire mengirim wire response
 * ke token itu. Di server_main.c tokennya sockaddr_in; di tes pipa,
 * tokennya id antrean. Semantik mengikuti Go:
 * - sesi turbotunnel per (ClientID, conv KCP), antrean downstream
 *   per ClientID, stash 1 paket, response ditahan maks 0,4 detik menunggu
 *   paket downstream pertama (terpotong bila query baru datang),
 * - per sesi: KCP -> Noise responder -> smux server -> relay TCP upstream. */
typedef struct {
    void *ctx;
    int (*send_wire)(void *ctx, const void *addr, size_t addr_len, const uint8_t *wire, size_t len);
} dnstt_server_transport;
typedef struct dnstt_server dnstt_server;
/* mode: DNSTT_MODE_TXT..DNSTT_MODE_SOA / DNSTT_MODE_ATXT (tetap) atau
 * DNSTT_MODE_AUTO (mengikuti QTYPE query per sesi, ala -record-type auto
 * server HC; QTYPE 28/AAAA dikenali sebagai sesi AAAA asli — ATXT hanya
 * bila mode tetap atxt).
 * max_udp: batas payload UDP response mode TXT (flag -mtu Go, 1232). */
dnstt_server *dnstt_server_new(const dnstt_server_transport *tp, const char *domain,
                               const uint8_t privkey[32], const char *upstream,
                               dnstt_mode mode, int max_udp);
/* Beri makan satu wire query. Aman dipanggil dari thread penerima. */
void dnstt_server_input(dnstt_server *sv, const void *addr, size_t addr_len,
                        const uint8_t *wire, size_t len);
/* Pabrik transport UDP untuk stream relay v2 (lihat dnstt_udp_relay.h).
 * Bawaan (NULL) = soket UDP beneran; tes memasang pabrik palsu supaya
 * relay bisa diuji lewat pipa tanpa UDP. Dipanggil sekali per stream
 * relay, dari thread stream itu; transport yang dikembalikan dimiliki
 * penangan stream (dibebaskan sesudah serve selesai). Panggil
 * SEBELUM sesi pertama masuk (tak ada kunci — jangan ubah sambil
 * server melayani). */
typedef dnstt_udp_transport *(*dnstt_udp_transport_factory)(void *ctx);
void dnstt_server_set_udp_factory(dnstt_server *sv,
                                  dnstt_udp_transport_factory factory,
                                  void *factory_ctx);
/* Penghitung downstream datagram satu sesi (diagnostik, log server
 * saja): balasan UDP diterima transport / dibuang karena peer tak
 * dikenal (IP/port sumber tidak ada di peta peer) / fragmen
 * diantrekan / fragmen terkirim ke client dalam respons / fragmen
 * dibuang lain (mode tak bisa bawa datagram, datagram kebesaran,
 * fragmen kedaluwarsa di stash). Pointer keluaran boleh NULL.
 * Return 0 bila sesi CID itu ketemu, -1 bila tidak. */
int dnstt_server_dgram_down_stats(dnstt_server *sv, const uint8_t cid[8],
                                  uint64_t *rx_out, uint64_t *unknown_out,
                                  uint64_t *queued_out, uint64_t *to_client_out,
                                  uint64_t *dropped_out);
/* Penghitung egress UDP satu sesi (diagnostik log server):
 * terkirim ke tujuan / tujuan terblokir dibuang / kena
 * rate-limit dibuang. Jalur datagram + relay digabung. */
int dnstt_server_dgram_egress_stats(dnstt_server *sv, const uint8_t cid[8],
                                    uint64_t *sent_out,
                                    uint64_t *blocked_out,
                                    uint64_t *rate_out);
void dnstt_server_free(dnstt_server *sv);
#endif
