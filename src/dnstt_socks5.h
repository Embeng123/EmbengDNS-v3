#ifndef DNSTT_SOCKS5_H
#define DNSTT_SOCKS5_H
/* Built-in SOCKS5 di server C (pengganti 3proxy) — EmbengDNS v3.
 *
 * Satu binary = DNSTT + proxy. Listener TCP di 127.0.0.1:1080 menerima
 * sesi SOCKS5 yang didial relay stream server (handle_stream di
 * dnstt_server.c, upstream tetap "127.0.0.1:1080"), persis seperti
 * 3proxy sebelumnya — jadi protokol HP<->server TIDAK berubah dan
 * APK tidak berubah.
 *
 * HANYA yang diperlukan (keputusan Paulina 2026-12-11 21:18 WIB):
 * - TCP: greeting no-auth saja (METHODS=[0x00], tolak metode lain);
 *   CMD=0x01 CONNECT saja; ATYP IPv4/domain/IPv6; reply standar +
 *   kode seperlunya (0 sukses, 1 gagal umum, 4 host tak terjangkau,
 *   5 koneksi ditolak); pompa byte dua arah.
 * - TIDAK dibuat: CMD BIND (0x02), CMD UDP ASSOCIATE (0x03), auth
 *   user/pass, GSSAPI, SOCKS4/4a, proxy HTTP/FTP/POP3, ACL, DNS
 *   proxy, rate limiting.
 *
 * UDP MURNI (pengingat Paulina 2026-12-12 02:11 WIB, "kata Gemini"):
 * modul ini TIDAK menyentuh UDP sama sekali — tidak ada soket UDP,
 * tidak ada UDP ASSOCIATE, tidak ada kirim-ulang. Datagram UDP
 * aplikasi tetap lewat jalur datagram murni (frame 0x02, marker d0):
 * dnstt_dgram.c + dgram_handle_input/dgram_recv_main di
 * dnstt_server.c mengirim datagram utuh sebagai paket UDP mentah
 * (transport soket UDP, sendto/recvfrom) dan balasannya kembali
 * sebagai datagram murni; DNS kirim ulang sendiri, QUIC pulih
 * sendiri. Bukti tes: tests/test_dgram_server.c (fake transport
 * mencatat datagram keluar utuh tanpa lewat relay TCP) dan
 * tests/test_socks5.c (CMD 0x03 ditolak REP 7; modul ini hanya
 * memakai SOCK_STREAM — grep SOCK_DGRAM/sendto/recvfrom di file
 * ini harus kosong). */
#define DNSTT_SOCKS5_HOST "127.0.0.1"
#define DNSTT_SOCKS5_PORT 1080
/* Anggaran TOTAL resolve+dial ke tujuan (ms), audit 2026-12-12:
 * dulu dial 10 dtk PER alamat berurutan + getaddrinfo tanpa batas
 * bisa menggantung thread >60 dtk. Sekarang resolve+dial semua
 * alamat selesai dalam anggaran ini. */
#ifndef DNSTT_SOCKS5_CONNECT_TIMEOUT_MS
#define DNSTT_SOCKS5_CONNECT_TIMEOUT_MS 10000
#endif
/* Batas getaddrinfo di dalam anggaran total di atas (ms): resolver
 * macet tidak boleh memakan seluruh anggaran dial. */
#ifndef DNSTT_SOCKS5_RESOLVE_TIMEOUT_MS
#define DNSTT_SOCKS5_RESOLVE_TIMEOUT_MS 5000
#endif
/* Tenggat baca fase jabat tangan (ms): client yang nyambung lalu diam
 * tidak boleh menggantung thread. */
#ifndef DNSTT_SOCKS5_HANDSHAKE_TIMEOUT_MS
#define DNSTT_SOCKS5_HANDSHAKE_TIMEOUT_MS 30000
#endif
/* Timeout idle pompa sesudah CONNECT (ms), audit 2026-12-12: dulu
 * tenggat dihapus total dan join pompa tanpa batas. Aktivitas apa
 * pun meresetnya; 10 menit diam total = koneksi ditutup (SSH/
 * aplikasi dengan keepalive tidak terpengaruh). Ditambah TCP
 * keepalive di kedua soket untuk peer mati diam-diam. */
#ifndef DNSTT_SOCKS5_IDLE_TIMEOUT_MS
#define DNSTT_SOCKS5_IDLE_TIMEOUT_MS 600000
#endif
/* Batas koneksi SOCKS5 aktif bersamaan (tiap koneksi 2 thread+2 fd).
 * Di atas ini koneksi baru ditutup langsung. 256 jauh di atas
 * kebutuhan teman-teman yang berbagi satu server, tapi membatasi
 * penumpukan thread/fd saat connect-gagal beruntun. */
#ifndef DNSTT_SOCKS5_MAX_CONN
#define DNSTT_SOCKS5_MAX_CONN 256
#endif

/* Jalankan listener SOCKS5 built-in di host:port (mis. 127.0.0.1:1080).
 * Bila port 0, kernel memilih port bebas dan nilai itu dikembalikan.
 * Return: nomor port yang terikat (>0) bila sukses, -1 bila gagal
 * (alasan sudah dilog ke stderr; pemanggil BOLEH tetap jalan tanpa
 * SOCKS5 built-in — dial upstream ke 1080 lalu mengenai apa pun
 * yang mendengarkan di sana, mis. 3proxy yang belum dimatikan).
 * Accept loop jalan di thread detached milik modul ini. */
int dnstt_socks5_start(const char *host, int port);
#endif
