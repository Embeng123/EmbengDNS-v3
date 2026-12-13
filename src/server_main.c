#define _DEFAULT_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <signal.h>
#include "dnstt_server.h"
#include "dnstt_kcp.h"   /* dnstt_kcp_set_window (jendela maksimum server) */
#include "dnstt_socks5.h"
#include "dnstt_noise.h"
/* Watermark pemilik: tertanam sebagai string di binary, tetap terbaca
 * pakai `strings` walaupun di-strip. Jangan dihapus — penanda Embeng. */
__attribute__((used)) static const char embengdns_server_signature[] =
    "embengdns-server :: EmbengDNS server :: (c) Embeng :: slowdns-c-port";
/* ---------- transport UDP ---------- */
struct udp_srv { int fd; };
static int udp_send_wire(void *ctx, const void *addr, size_t addr_len, const uint8_t *wire, size_t len) {
    struct udp_srv *u = ctx;
    ssize_t n = sendto(u->fd, wire, len, 0, (const struct sockaddr *)addr, (socklen_t)addr_len);
    return n == (ssize_t)len ? 0 : -1;
}
static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;   /* versi lama menerima 'g'..'z' sebagai nilai >= 16 */
}
static int unhex(const char *s, uint8_t *out, size_t n) {
    if (strlen(s) < 2 * n) return -1;
    for (size_t i = 0; i < n; i++) {
        int hi = hexval(s[2*i]), lo = hexval(s[2*i+1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)(hi * 16 + lo);
    }
    return 0;
}
static void tohex(const uint8_t *in, size_t n, char *out) {
    static const char *H = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) { out[2*i] = H[in[i] >> 4]; out[2*i+1] = H[in[i] & 15]; }
    out[2*n] = 0;
}
static int read_key_file(const char *path, uint8_t key[32]) {
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    char hex[256] = {0};
    size_t r = fread(hex, 1, sizeof hex - 1, f);
    fclose(f);
    (void)r;
    /* Go noise.ReadKey: hex, spasi/newline di sekitar ditoleransi */
    char *p = hex;
    while (*p == ' ' || *p == '\n' || *p == '\r' || *p == '\t') p++;
    return unhex(p, key, 32);
}
static int write_key_file(const char *path, const uint8_t key[32], int priv) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, priv ? 0400 : 0644);
    if (fd < 0) return -1;
    FILE *f = fdopen(fd, "w");
    if (!f) { close(fd); return -1; }
    char hex[65]; tohex(key, 32, hex);
    fprintf(f, "%s\n", hex);
    fclose(f);
    return 0;
}
static void usage(const char *prog) {
    fprintf(stderr,
        "embengdns-server :: %s\n"
        "usage: %s -gen-key [-privkey-file F] [-pubkey-file F]\n"
        "       %s -udp <addr> -privkey-file <file> [-mode txt|atxt|1|2|3|4|5|6|10|28|48|64|65|auto] [-mtu N] <domain> <upstream>\n"
        "       mode: txt=DNSTT ori, atxt=header AAAA + body TXT (legacy XL), 1=A 2=NS 3=MD 4=MF 5=CNAME 6=SOA (modif HC), 10=NULL 28=AAAA asli 48=DNSKEY 64=SVCB 65=HTTPS, auto=ikut QTYPE client\n"
        "       mode manual lain (nama atau nomor QTYPE): uri(256), caa(257), mx(15), ptr(12), srv(33), cert(37), ds(43), sshfp(44), rrsig(46), nsec(47), nsec3(50), tlsa(52), smimea(53), hip(55), cds(59), openpgpkey(61), spf(99), hinfo(13), rp(17), naptr(35), kx(36), dname(39), mg(8), mr(9), wks(11), minfo(14), rt(21), sig(24), key(25), px(26), nxt(30), atma(34), a6(38), sink(40), apl(42), ipseckey(45), dhcid(49), nsec3param(51), ninfo(56), tkey(249)\n",
        embengdns_server_signature, prog, prog);
}
int main(int argc, char **argv) {
    /* Sama seperti client: relay menulis ke socket TCP upstream; peer
     * putus tak boleh membunuh server lewat SIGPIPE. */
    signal(SIGPIPE, SIG_IGN);
    const char *udp_addr = NULL, *privkey_hex = NULL, *privkey_file = NULL, *pubkey_file = NULL, *mode_str = NULL;
    int gen_key = 0, max_udp = 1232;
    const char *pos[2] = {0, 0}; int npos = 0;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "-gen-key")) gen_key = 1;
        else if (!strcmp(argv[i], "-udp") && i + 1 < argc) udp_addr = argv[++i];
        else if (!strcmp(argv[i], "-privkey") && i + 1 < argc) privkey_hex = argv[++i];
        else if (!strcmp(argv[i], "-privkey-file") && i + 1 < argc) privkey_file = argv[++i];
        else if (!strcmp(argv[i], "-pubkey-file") && i + 1 < argc) pubkey_file = argv[++i];
        else if (!strcmp(argv[i], "-mode") && i + 1 < argc) mode_str = argv[++i];
        else if (!strcmp(argv[i], "-mtu") && i + 1 < argc) max_udp = atoi(argv[++i]);
        else if (argv[i][0] == '-') { usage(argv[0]); return 2; }
        else if (npos < 2) pos[npos++] = argv[i];
        else { usage(argv[0]); return 2; }
    }
    if (gen_key) {
        if (npos != 0 || udp_addr || privkey_hex) { usage(argv[0]); return 2; }
        uint8_t priv[32], pub[32];
        if (dnstt_noise_gen_keypair(priv, pub) != 0) { fprintf(stderr, "embengdns-server: gagal membuat keypair\n"); return 1; }
        char hex[65];
        if (privkey_file) {
            if (write_key_file(privkey_file, priv, 1) != 0) { fprintf(stderr, "embengdns-server: gagal tulis %s: %s\n", privkey_file, strerror(errno)); return 1; }
            printf("privkey written to %s\n", privkey_file);
        } else { tohex(priv, 32, hex); printf("privkey %s\n", hex); }
        if (pubkey_file) {
            if (write_key_file(pubkey_file, pub, 0) != 0) { fprintf(stderr, "embengdns-server: gagal tulis %s: %s\n", pubkey_file, strerror(errno)); return 1; }
            printf("pubkey  written to %s\n", pubkey_file);
        } else { tohex(pub, 32, hex); printf("pubkey  %s\n", hex); }
        return 0;
    }
    if (!udp_addr || npos != 2) { usage(argv[0]); return 2; }
    uint8_t privkey[32];
    if (privkey_file && privkey_hex) { fprintf(stderr, "embengdns-server: pakai salah satu -privkey / -privkey-file\n"); return 2; }
    if (privkey_file) {
        if (read_key_file(privkey_file, privkey) != 0) { fprintf(stderr, "embengdns-server: privkey-file tidak valid: %s\n", privkey_file); return 1; }
    } else if (privkey_hex) {
        if (unhex(privkey_hex, privkey, 32) != 0) { fprintf(stderr, "embengdns-server: privkey harus 64 hex\n"); return 1; }
    } else {
        fprintf(stderr, "embengdns-server: -privkey-file wajib (atau -privkey)\n");
        return 2;
    }
    dnstt_mode mode = DNSTT_MODE_TXT;
    if (mode_str) {
        if (dnstt_mode_parse(mode_str, &mode) != 0) { fprintf(stderr, "embengdns-server: mode tidak dikenal: %s\n", mode_str); return 2; }
    }
    /* socket UDP */
    char host[256], port[32];
    const char *colon = strrchr(udp_addr, ':');
    if (!colon) { fprintf(stderr, "embengdns-server: -udp harus host:port\n"); return 1; }
    snprintf(host, sizeof host, "%.*s", (int)(colon - udp_addr), udp_addr);
    snprintf(port, sizeof port, "%s", colon + 1);
    struct addrinfo hints = {0}, *res = NULL;
    hints.ai_family = AF_INET; hints.ai_socktype = SOCK_DGRAM; hints.ai_flags = AI_PASSIVE;
    /* host kosong (":53") = wildcard: getaddrinfo butuh NULL, bukan "" */
    if (getaddrinfo(host[0] ? host : NULL, port, &hints, &res) != 0 || !res) { fprintf(stderr, "embengdns-server: alamat UDP tidak valid: %s\n", udp_addr); return 1; }
    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0 || bind(fd, res->ai_addr, res->ai_addrlen) != 0) {
        fprintf(stderr, "embengdns-server: bind %s gagal: %s\n", udp_addr, strerror(errno));
        return 1;
    }
    freeaddrinfo(res);
    /* perbesar buffer terima sebisanya (abaikan kegagalan) */
    int rcvbuf = 4 * 1024 * 1024;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof rcvbuf);
    struct udp_srv uctx = { fd };
    dnstt_server_transport tp = { &uctx, udp_send_wire };
    /* Jendela KCP server = maksimum (2048) sebelum sesi mana pun
     * dibuat, supaya window kirim server tidak menahan client
     * berjendela 1024/2048. Client bawaan (512) tidak ikut terdorong:
     * ikcp_flush membatasi pengiriman ke min(snd_wnd, rmt_wnd), dan
     * rmt_wnd adalah iklan rcv window client (seg.wnd =
     * ikcp_wnd_unused lawan, dibaca di ikcp_input) — jadi server
     * tetap hanya mengirim sebanyak yang client iklankan. Antrean
     * downstream per CID (QUEUE_SIZE) sudah >= angka ini. */
    dnstt_kcp_set_window(2048);
    dnstt_server *sv = dnstt_server_new(&tp, pos[0], privkey, pos[1], mode, max_udp);
    if (!sv) { fprintf(stderr, "embengdns-server: gagal inisialisasi\n"); return 1; }
    uint8_t pub[32]; char hex[65];
    if (dnstt_noise_pubkey_from_privkey(privkey, pub) == 0) { tohex(pub, 32, hex); fprintf(stderr, "embengdns-server: pubkey %s\n", hex); }
    fprintf(stderr, "embengdns-server: mendengarkan UDP %s, domain %s, upstream %s, mode %s, mtu %d\n",
            udp_addr, pos[0], pos[1], mode_str ? mode_str : "txt", max_udp);
    /* SOCKS5 built-in (pengganti 3proxy): listener di 127.0.0.1:1080.
     * Relay stream server mendial upstream (biasanya 127.0.0.1:1080)
     * dan sesi SOCKS5 dari HP diteruskan ke listener ini. Bila bind
     * gagal (mis. 3proxy belum dimatikan), server TETAP jalan — dial
     * upstream mengenai apa pun yang mendengarkan di 1080. */
    if (dnstt_socks5_start(DNSTT_SOCKS5_HOST, DNSTT_SOCKS5_PORT) < 0)
        fprintf(stderr, "embengdns-server: peringatan: SOCKS5 built-in tidak aktif (lihat log di atas)\n");
    for (;;) {
        uint8_t buf[8192];
        struct sockaddr_in src; socklen_t slen = sizeof src;
        ssize_t n = recvfrom(fd, buf, sizeof buf, 0, (struct sockaddr *)&src, &slen);
        if (n < 0) { if (errno == EINTR) continue; fprintf(stderr, "embengdns-server: recvfrom: %s\n", strerror(errno)); continue; }
        dnstt_server_input(sv, &src, (size_t)slen, buf, (size_t)n);
    }
    return 0;
}
