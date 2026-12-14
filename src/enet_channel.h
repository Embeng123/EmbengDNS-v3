/* Prototipe antarmuka kanal andal gaya ENet di atas Noise_NK.
 *
 * Ini BUKAN vendoring ENet asli — ini kontrak API yang akan diisi
 * ENet (MIT, ~7 file C) saat integrasi, supaya sisa mesin (DNS,
 * datagram UDP murni, SOCKS5) tidak berubah.
 *
 * Pemetaan ke EmbengDNS sekarang:
 *   KCP (ikcp_*) + smux  ->  enet_channel_* (1 kanal per aliran TCP,
 *                             atau 1 kanal + stream id di payload)
 *   Noise_NK             ->  tetap, enkripsi per paket sebelum DNS
 *   datagram UDP murni   ->  TIDAK lewat sini, tetap .d0. seperti v2
 *   pacer                ->  gerbang QPS sebelum query DNS keluar
 */
#ifndef EMBENG_ENET_CHANNEL_H
#define EMBENG_ENET_CHANNEL_H

#include <stddef.h>
#include <stdint.h>
#include "pacer.h"

typedef struct embeng_enet embeng_enet;

/* Output: paket terenkripsi Noise siap dibungkus query DNS.
 * Kembalikan 0 bila pacer menahan (coba lagi sesudah wait_ms). */
typedef int (*embeng_enet_output_fn)(void *user, const uint8_t *pkt,
                                     size_t len);

embeng_enet *embeng_enet_new(embeng_enet_output_fn out, void *user,
                             const uint8_t server_pubkey[32],
                             embeng_pacer *pacer);
void embeng_enet_free(embeng_enet *e);

/* Aliran TCP baru (pengganti smux stream). */
int embeng_enet_open(embeng_enet *e, uint32_t stream_id);
int embeng_enet_send(embeng_enet *e, uint32_t stream_id,
                     const uint8_t *data, size_t len);
int embeng_enet_close(embeng_enet *e, uint32_t stream_id);

/* Paket masuk dari balasan DNS (sudah didekripsi Noise). */
int embeng_enet_input(embeng_enet *e, const uint8_t *pkt, size_t len,
                      uint64_t now_ms);

/* Panggil berkala: retransmit, ACK, pacing. */
void embeng_enet_tick(embeng_enet *e, uint64_t now_ms);

#endif
