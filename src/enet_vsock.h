#ifndef EMBENG_ENET_VSOCK_H
#define EMBENG_ENET_VSOCK_H
#include <stddef.h>
#include <stdint.h>
/* Socket virtual ENet: paket ENet tidak lewat UDP asli, tapi
 * diserahkan ke pemilik (query DNS client / antrean downstream
 * server) dan paket masuk disuntikkan dari balasan/query DNS.
 * Satu entri per ENetHost (host->socket = id palsu dari sini). */
typedef int (*embeng_vsock_send_fn)(void *user, const uint8_t *pkt, size_t len);
/* Pasang pemilik sesudah enet_host_create (sebelum connect/service). */
int embeng_vsock_attach(int sock, embeng_vsock_send_fn send_fn, void *user);
/* Suntik satu paket masuk (plaintext ENet, sudah didekripsi PSK). */
int embeng_vsock_inject(int sock, const uint8_t *pkt, size_t len);
/* Alamat palsu peer: sama di kedua sisi supaya ENet mencocokkan. */
#define EMBENG_VSOCK_PEER_HOST 0x01020304u /* network order bytes 1.2.3.4 */
#define EMBENG_VSOCK_PEER_PORT 4242
#endif
