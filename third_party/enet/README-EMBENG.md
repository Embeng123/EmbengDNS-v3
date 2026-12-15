# ENet vendor (EmbengDNS v3)

ENet 1.3.18, lisensi MIT (lihat LICENSE), dari
https://github.com/lsalzman/enet tag v1.3.18.

Yang diambil: callbacks.c, compress.c, host.c, list.c, packet.c,
peer.c, protocol.c, include/enet/*.h.
Yang TIDAK diambil: unix.c / win32.c — diganti src/enet_vsock.c
(socket virtual: paket ENet dibungkus query DNS, bukan UDP asli).

Patch lokal (2 baris di include/enet/protocol.h):
- ENET_PROTOCOL_MINIMUM_MTU 576 -> 80 (budget query DNS ~180 byte)
- ENET_PROTOCOL_MINIMUM_WINDOW_SIZE 4096 -> 1024 (window kecil
  supaya tidak membanjiri pacer di MTU DNS kecil)
