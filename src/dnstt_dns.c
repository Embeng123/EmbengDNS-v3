#include "dnstt_dns.h"
#include "base32.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

static int skip_name(const uint8_t *w, size_t len, size_t *o);

int dnstt_encode_qname(const dnstt_client_id *cid, const uint8_t *packet,
                       size_t packet_len, const char *domain,
                       void (*rng)(uint8_t *buf, size_t n),
                       char *out, size_t out_cap) {
    if (packet_len > DNSTT_MAX_PACKET) return -1;
    /* decoded = ClientID(8) + [224+n, padding(n)] + [len, packet] */
    uint8_t decoded[8 + 1 + 8 + 1 + DNSTT_MAX_PACKET];
    size_t d = 0;
    memcpy(decoded + d, cid->id, 8); d += 8;
    int n = packet_len == 0 ? 8 : 3; /* numPadding / numPaddingForPoll di Go */
    decoded[d++] = (uint8_t)(224 + n);
    rng(decoded + d, (size_t)n); d += (size_t)n;
    if (packet_len > 0) { decoded[d++] = (uint8_t)packet_len; memcpy(decoded + d, packet, packet_len); d += packet_len; }
    char enc[512];
    int e = base32_encode(decoded, d, enc, sizeof enc);
    if (e < 0) return -1;
    /* potong label maks 63, lalu .domain */
    size_t o = 0;
    for (int i = 0; i < e; i += 63) {
        int chunk = e - i > 63 ? 63 : e - i;
        if (o + (size_t)chunk + 1 + strlen(domain) + 1 > out_cap) return -1;
        if (o) out[o++] = '.';
        memcpy(out + o, enc + i, (size_t)chunk); o += (size_t)chunk;
    }
    if (o + 1 + strlen(domain) + 1 > out_cap) return -1;
    out[o++] = '.'; strcpy(out + o, domain); o += strlen(domain);
    return (int)o;
}

int dnstt_encode_qname_dgram(const dnstt_client_id *cid, const uint8_t *packet,
                             size_t packet_len, const char *domain,
                             void (*rng)(uint8_t *buf, size_t n),
                             char *out, size_t out_cap) {
    /* Sama persis dengan dnstt_encode_qname, hanya domain-nya
     * didahului label marker "d0". */
    char d0domain[512];
    if (snprintf(d0domain, sizeof d0domain, "d0.%s", domain) >= (int)sizeof d0domain) return -1;
    return dnstt_encode_qname(cid, packet, packet_len, d0domain, rng, out, out_cap);
}

int dnstt_decode_downstream(const uint8_t *payload, size_t len,
                            void (*cb)(const uint8_t *, size_t, void *), void *ctx) {
    size_t i = 0; int count = 0;
    while (i < len) {
        /* Ekor yang tidak lengkap (frame terpotong di ujung response)
         * itu NORMAL di protokol streaming: frame itu berlanjut di
         * response berikut dan KCP akan mengirim ulang bagiannya yang
         * hilang. Berhenti dan laporkan paket utuh yang sudah diberi
         * makan — JANGAN -1, karena paket-paket itu sudah terkirim. */
        if (len - i < 2) break;
        size_t n = ((size_t)payload[i] << 8) | payload[i+1]; i += 2;
        if (len - i < n) break;
        if (n == 0) continue;   /* frame kosong = bantalan nol di ujung
                                   stream mode chunked (A/AAAA); bukan data,
                                   lewati tanpa memanggil cb */
        cb(payload + i, n, ctx); i += n; count++;
    }
    return count;
}

static int write_name(uint8_t *out, size_t cap, size_t *o, const char *name) {
    const char *p = name;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t l = dot ? (size_t)(dot - p) : strlen(p);
        if (l == 0 || l > 63 || *o + 1 + l > cap) return -1;
        out[(*o)++] = (uint8_t)l; memcpy(out + *o, p, l); *o += l;
        if (!dot) break;
        p = dot + 1;
    }
    if (*o + 1 > cap) return -1;
    out[(*o)++] = 0; return 0;
}

int dnstt_build_query_wire_typed_edns(uint16_t id, const char *qname, uint16_t qtype,
                                      int edns_size, uint8_t *out, size_t out_cap) {
    if (out_cap < 12) return -1;
    edns_size = dnstt_edns_clamp(edns_size);
    size_t o = 0;
    out[o++] = id >> 8; out[o++] = id & 255;
    out[o++] = 0x01; out[o++] = 0x00;          /* flags RD=1 */
    out[o++] = 0; out[o++] = 1;                /* QDCOUNT */
    out[o++] = 0; out[o++] = 0;                /* ANCOUNT */
    out[o++] = 0; out[o++] = 0;                /* NSCOUNT */
    out[o++] = 0; out[o++] = 1;                /* ARCOUNT (EDNS OPT) */
    if (write_name(out, out_cap, &o, qname) < 0) return -1;
    if (o + 4 > out_cap) return -1;
    out[o++] = (uint8_t)(qtype >> 8); out[o++] = (uint8_t)(qtype & 255); /* QTYPE */
    out[o++] = 0; out[o++] = 1;                /* QCLASS IN */
    /* OPT: name=root, type=41, class=ukuran EDNS, ttl=0, rdlen=0.
     * Dulu class selalu 1400 (ala Tomato Tunnel: balasan dibatasi
     * ~1400 byte supaya tidak kepotong di DNS operator). v1-speed:
     * default 4096 (data ~3-4x lipat per response); bila 4096 tidak
     * dijawab, sesi otomatis turun ke 1400 (fallback). */
    if (o + 11 > out_cap) return -1;
    out[o++] = 0; out[o++] = 0; out[o++] = 41;
    out[o++] = (uint8_t)(edns_size >> 8); out[o++] = (uint8_t)(edns_size & 255);
    out[o++] = 0; out[o++] = 0; out[o++] = 0; out[o++] = 0;
    out[o++] = 0; out[o++] = 0;
    return (int)o;
}

int dnstt_build_query_wire_typed(uint16_t id, const char *qname, uint16_t qtype, uint8_t *out, size_t out_cap) {
    return dnstt_build_query_wire_typed_edns(id, qname, qtype, DNSTT_EDNS_FALLBACK, out, out_cap);
}

int dnstt_build_query_wire(uint16_t id, const char *qname, uint8_t *out, size_t out_cap) {
    return dnstt_build_query_wire_typed(id, qname, 16, out, out_cap);
}

uint16_t dnstt_mode_qtype(dnstt_mode mode) {
    if (mode == DNSTT_MODE_TXT) return 16;
    if (mode == DNSTT_MODE_ATXT) return 28;   /* AAAA: hanya header yang beda */
    return (uint16_t)mode;
}

int dnstt_mode_framed(dnstt_mode mode) {
    /* NS: terverifikasi TANPA prefix (clue reverse). Lainnya: tebakan
     * terbaik = framing ori dipertahankan setelah decode. */
    return mode == DNSTT_MODE_NS ? 0 : 1;
}

int dnstt_mode_chunked(dnstt_mode mode) {
    return mode == DNSTT_MODE_A || mode == DNSTT_MODE_AAAA;
}

int dnstt_mode_chunk_data(dnstt_mode mode) {
    if (mode == DNSTT_MODE_A) return 3;     /* RDATA 4 byte: [nomor][3 data] */
    if (mode == DNSTT_MODE_AAAA) return 15; /* RDATA 16 byte: [nomor][15 data] */
    return 0;
}

int dnstt_mode_chunk_pad(dnstt_mode mode) {
    int d = dnstt_mode_chunk_data(mode);
    return d > 0 ? d - 1 : 0;
}

int dnstt_mode_is_addr(dnstt_mode mode) {
    return mode == DNSTT_MODE_A || mode == DNSTT_MODE_AAAA;
}

const char *dnstt_mode_name(dnstt_mode mode) {
    switch (mode) {
    case DNSTT_MODE_TXT: return "txt";
    case DNSTT_MODE_A: return "a";
    case DNSTT_MODE_NS: return "ns";
    case DNSTT_MODE_MD: return "md";
    case DNSTT_MODE_MF: return "mf";
    case DNSTT_MODE_CNAME: return "cname";
    case DNSTT_MODE_SOA: return "soa";
    case DNSTT_MODE_ATXT: return "atxt";
    case DNSTT_MODE_NULL: return "null";
    case DNSTT_MODE_AAAA: return "aaaa";
    case DNSTT_MODE_DNSKEY: return "dnskey";
    case DNSTT_MODE_SVCB: return "svcb";
    case DNSTT_MODE_HTTPS: return "https";
    case DNSTT_MODE_MG: return "mg";
    case DNSTT_MODE_MR: return "mr";
    case DNSTT_MODE_WKS: return "wks";
    case DNSTT_MODE_PTR: return "ptr";
    case DNSTT_MODE_HINFO: return "hinfo";
    case DNSTT_MODE_MINFO: return "minfo";
    case DNSTT_MODE_MX: return "mx";
    case DNSTT_MODE_RP: return "rp";
    case DNSTT_MODE_RT: return "rt";
    case DNSTT_MODE_SIG: return "sig";
    case DNSTT_MODE_KEY: return "key";
    case DNSTT_MODE_PX: return "px";
    case DNSTT_MODE_NXT: return "nxt";
    case DNSTT_MODE_SRV: return "srv";
    case DNSTT_MODE_ATMA: return "atma";
    case DNSTT_MODE_NAPTR: return "naptr";
    case DNSTT_MODE_KX: return "kx";
    case DNSTT_MODE_CERT: return "cert";
    case DNSTT_MODE_A6: return "a6";
    case DNSTT_MODE_DNAME: return "dname";
    case DNSTT_MODE_SINK: return "sink";
    case DNSTT_MODE_APL: return "apl";
    case DNSTT_MODE_DS: return "ds";
    case DNSTT_MODE_SSHFP: return "sshfp";
    case DNSTT_MODE_IPSECKEY: return "ipseckey";
    case DNSTT_MODE_RRSIG: return "rrsig";
    case DNSTT_MODE_NSEC: return "nsec";
    case DNSTT_MODE_DHCID: return "dhcid";
    case DNSTT_MODE_NSEC3: return "nsec3";
    case DNSTT_MODE_NSEC3PARAM: return "nsec3param";
    case DNSTT_MODE_TLSA: return "tlsa";
    case DNSTT_MODE_SMIMEA: return "smimea";
    case DNSTT_MODE_HIP: return "hip";
    case DNSTT_MODE_NINFO: return "ninfo";
    case DNSTT_MODE_CDS: return "cds";
    case DNSTT_MODE_OPENPGPKEY: return "openpgpkey";
    case DNSTT_MODE_SPF: return "spf";
    case DNSTT_MODE_TKEY: return "tkey";
    case DNSTT_MODE_URI: return "uri";
    case DNSTT_MODE_CAA: return "caa";
    case DNSTT_MODE_AUTO: return "auto";
    default: return "?";
    }
}

int dnstt_mode_from_qtype(uint16_t qtype, dnstt_mode *out) {
    switch (qtype) {
    case 16: *out = DNSTT_MODE_TXT; return 0;
    case 28: *out = DNSTT_MODE_AAAA; return 0;  /* AAAA ASLI (Tahap 9);
                                                    ATXT bukan di sini:
                                                    atxt hanya mode tetap
                                                    server/client, bukan
                                                    hasil dispatch auto */
    case 10: *out = DNSTT_MODE_NULL; return 0;
    case 48: *out = DNSTT_MODE_DNSKEY; return 0;
    case 64: *out = DNSTT_MODE_SVCB; return 0;
    case 65: *out = DNSTT_MODE_HTTPS; return 0;
    /* QTYPE generik baru (v2, 2026-12-10). 7 (MB) dan 29 (LOC) sengaja
     * tidak ada: MB bertabrakan dengan ATXT internal, LOC RDATA-nya
     * tetap 16 byte tanpa ekor variabel. */
    case 8: *out = DNSTT_MODE_MG; return 0;
    case 9: *out = DNSTT_MODE_MR; return 0;
    case 11: *out = DNSTT_MODE_WKS; return 0;
    case 12: *out = DNSTT_MODE_PTR; return 0;
    case 13: *out = DNSTT_MODE_HINFO; return 0;
    case 14: *out = DNSTT_MODE_MINFO; return 0;
    case 15: *out = DNSTT_MODE_MX; return 0;
    case 17: *out = DNSTT_MODE_RP; return 0;
    case 21: *out = DNSTT_MODE_RT; return 0;
    case 24: *out = DNSTT_MODE_SIG; return 0;
    case 25: *out = DNSTT_MODE_KEY; return 0;
    case 26: *out = DNSTT_MODE_PX; return 0;
    case 30: *out = DNSTT_MODE_NXT; return 0;
    case 33: *out = DNSTT_MODE_SRV; return 0;
    case 34: *out = DNSTT_MODE_ATMA; return 0;
    case 35: *out = DNSTT_MODE_NAPTR; return 0;
    case 36: *out = DNSTT_MODE_KX; return 0;
    case 37: *out = DNSTT_MODE_CERT; return 0;
    case 38: *out = DNSTT_MODE_A6; return 0;
    case 39: *out = DNSTT_MODE_DNAME; return 0;
    case 40: *out = DNSTT_MODE_SINK; return 0;
    case 42: *out = DNSTT_MODE_APL; return 0;
    case 43: *out = DNSTT_MODE_DS; return 0;
    case 44: *out = DNSTT_MODE_SSHFP; return 0;
    case 45: *out = DNSTT_MODE_IPSECKEY; return 0;
    case 46: *out = DNSTT_MODE_RRSIG; return 0;
    case 47: *out = DNSTT_MODE_NSEC; return 0;
    case 49: *out = DNSTT_MODE_DHCID; return 0;
    case 50: *out = DNSTT_MODE_NSEC3; return 0;
    case 51: *out = DNSTT_MODE_NSEC3PARAM; return 0;
    case 52: *out = DNSTT_MODE_TLSA; return 0;
    case 53: *out = DNSTT_MODE_SMIMEA; return 0;
    case 55: *out = DNSTT_MODE_HIP; return 0;
    case 56: *out = DNSTT_MODE_NINFO; return 0;
    case 59: *out = DNSTT_MODE_CDS; return 0;
    case 61: *out = DNSTT_MODE_OPENPGPKEY; return 0;
    case 99: *out = DNSTT_MODE_SPF; return 0;
    case 249: *out = DNSTT_MODE_TKEY; return 0;
    case 256: *out = DNSTT_MODE_URI; return 0;
    case 257: *out = DNSTT_MODE_CAA; return 0;
    case 1: case 2: case 3: case 4: case 5: case 6:
        *out = (dnstt_mode)qtype; return 0;
    default: return -1;
    }
}

int dnstt_mode_parse(const char *s, dnstt_mode *out) {
    if (!s) return -1;
    if (!strcmp(s, "txt")) { *out = DNSTT_MODE_TXT; return 0; }
    if (!strcmp(s, "atxt")) { *out = DNSTT_MODE_ATXT; return 0; }
    if (!strcmp(s, "auto")) { *out = DNSTT_MODE_AUTO; return 0; }
    if (!strcmp(s, "a") || !strcmp(s, "1")) { *out = DNSTT_MODE_A; return 0; }
    if (!strcmp(s, "ns") || !strcmp(s, "2")) { *out = DNSTT_MODE_NS; return 0; }
    if (!strcmp(s, "md") || !strcmp(s, "3")) { *out = DNSTT_MODE_MD; return 0; }
    if (!strcmp(s, "mf") || !strcmp(s, "4")) { *out = DNSTT_MODE_MF; return 0; }
    if (!strcmp(s, "cname") || !strcmp(s, "5")) { *out = DNSTT_MODE_CNAME; return 0; }
    if (!strcmp(s, "soa") || !strcmp(s, "6")) { *out = DNSTT_MODE_SOA; return 0; }
    if (!strcmp(s, "null") || !strcmp(s, "10")) { *out = DNSTT_MODE_NULL; return 0; }
    if (!strcmp(s, "aaaa") || !strcmp(s, "28")) { *out = DNSTT_MODE_AAAA; return 0; }
    if (!strcmp(s, "dnskey") || !strcmp(s, "48")) { *out = DNSTT_MODE_DNSKEY; return 0; }
    if (!strcmp(s, "svcb") || !strcmp(s, "64")) { *out = DNSTT_MODE_SVCB; return 0; }
    if (!strcmp(s, "https") || !strcmp(s, "65")) { *out = DNSTT_MODE_HTTPS; return 0; }
    /* Nama mode generik baru (tabel: mudah ditambah — cukup satu baris
     * per mode). Nomor QTYPE ditangani fallback numerik di bawah. */
    static const struct { const char *name; dnstt_mode mode; } NEW_MODE_NAMES[] = {
        { "mg", DNSTT_MODE_MG }, { "mr", DNSTT_MODE_MR },
        { "wks", DNSTT_MODE_WKS }, { "ptr", DNSTT_MODE_PTR },
        { "hinfo", DNSTT_MODE_HINFO }, { "minfo", DNSTT_MODE_MINFO },
        { "mx", DNSTT_MODE_MX }, { "rp", DNSTT_MODE_RP },
        { "rt", DNSTT_MODE_RT }, { "sig", DNSTT_MODE_SIG },
        { "key", DNSTT_MODE_KEY }, { "px", DNSTT_MODE_PX },
        { "nxt", DNSTT_MODE_NXT }, { "srv", DNSTT_MODE_SRV },
        { "atma", DNSTT_MODE_ATMA },
        { "naptr", DNSTT_MODE_NAPTR }, { "kx", DNSTT_MODE_KX },
        { "cert", DNSTT_MODE_CERT }, { "a6", DNSTT_MODE_A6 },
        { "dname", DNSTT_MODE_DNAME }, { "sink", DNSTT_MODE_SINK },
        { "apl", DNSTT_MODE_APL }, { "ds", DNSTT_MODE_DS },
        { "sshfp", DNSTT_MODE_SSHFP }, { "ipseckey", DNSTT_MODE_IPSECKEY },
        { "rrsig", DNSTT_MODE_RRSIG }, { "nsec", DNSTT_MODE_NSEC },
        { "dhcid", DNSTT_MODE_DHCID }, { "nsec3", DNSTT_MODE_NSEC3 },
        { "nsec3param", DNSTT_MODE_NSEC3PARAM }, { "tlsa", DNSTT_MODE_TLSA },
        { "smimea", DNSTT_MODE_SMIMEA }, { "hip", DNSTT_MODE_HIP },
        { "ninfo", DNSTT_MODE_NINFO }, { "cds", DNSTT_MODE_CDS },
        { "openpgpkey", DNSTT_MODE_OPENPGPKEY }, { "spf", DNSTT_MODE_SPF },
        { "tkey", DNSTT_MODE_TKEY }, { "uri", DNSTT_MODE_URI },
        { "caa", DNSTT_MODE_CAA },
    };
    for (size_t i = 0; i < sizeof NEW_MODE_NAMES / sizeof *NEW_MODE_NAMES; i++)
        if (!strcmp(s, NEW_MODE_NAMES[i].name)) { *out = NEW_MODE_NAMES[i].mode; return 0; }
    /* Nomor QTYPE mentah ("256" -> URI, "15" -> MX, dst.). Angka mode
     * lama sudah ditangani eksplisit di atas; yang tidak dikenal
     * (mis. "7" = MB, "29" = LOC, "41" = OPT) ditolak. */
    {
        char *end = NULL;
        long n = strtol(s, &end, 10);
        if (end && *end == 0 && n > 0 && n <= 65535) {
            dnstt_mode m;
            if (dnstt_mode_from_qtype((uint16_t)n, &m) == 0) { *out = m; return 0; }
        }
    }
    return -1;
}

/* Tabel bentuk RDATA mode generik baru: mode -> bentuk + panjang header.
 * Header kebanyakan nol (field numerik diisi 0, data tunnel setelahnya);
 * CAA memakai tag "issue" (lihat CAA_HDR di bawah). Panjang header =
 * jumlah byte field numerik wajib di depan RDATA:
 *   HDR 2: SSHFP (alg+tipe sidik), HIP (panjang HIT+algoritma)
 *   HDR 3: TLSA/SMIMEA (penggunaan+selektor+tipe cocok), DHCID
 *          (tipe id+tipe digest), IPSECKEY (didahulukan+tipe gateway+alg)
 *   HDR 4: DS/CDS (key tag+alg+tipe digest), KEY (flags+protokol+alg)
 *   HDR 5: CERT (tipe sert+key tag+alg), WKS (alamat+protokol),
 *          NSEC3/NSEC3PARAM (alg hash+flags+iterasi+panjang salt)
 *   HDR 7: NAPTR (urutan+pilihan + 3 string kosong: flags, layanan,
 *          regexp)
 * URI (256) dan CAA (257) TIDAK di tabel ini: keduanya punya format
 * khusus yang sah RFC (lihat blok CAA/URI di bawah), bukan header +
 * byte mentah — byte mentah di value CAA / target URI tidak sah dan
 * resolver yang memvalidasi bisa membuangnya.
 *   HDR 18: SIG/RRSIG (tipe tercakup+alg+label+TTL asal+2x waktu+key tag)
 *   HDR_NAME 1: A6 (panjang prefix), 2: MX/RT/KX (pilihan),
 *          6: SRV (prioritas+berat+port), 7: NAPTR (lihat atas)
 *   HDR_NAME2 2: PX (pilihan) */
static const struct { dnstt_mode mode; dnstt_rshape shape; uint8_t hdr_len; } MODE_SHAPES[] = {
    { DNSTT_MODE_MG, DNSTT_SHAPE_NAME, 0 },
    { DNSTT_MODE_MR, DNSTT_SHAPE_NAME, 0 },
    { DNSTT_MODE_WKS, DNSTT_SHAPE_HDR, 5 },
    { DNSTT_MODE_PTR, DNSTT_SHAPE_NAME, 0 },
    { DNSTT_MODE_HINFO, DNSTT_SHAPE_RAW, 0 },
    { DNSTT_MODE_MINFO, DNSTT_SHAPE_NAME2, 0 },
    { DNSTT_MODE_MX, DNSTT_SHAPE_HDR_NAME, 2 },
    { DNSTT_MODE_RP, DNSTT_SHAPE_NAME2, 0 },
    { DNSTT_MODE_RT, DNSTT_SHAPE_HDR_NAME, 2 },
    { DNSTT_MODE_SIG, DNSTT_SHAPE_HDR, 18 },
    { DNSTT_MODE_KEY, DNSTT_SHAPE_HDR, 4 },
    { DNSTT_MODE_PX, DNSTT_SHAPE_HDR_NAME2, 2 },
    { DNSTT_MODE_NXT, DNSTT_SHAPE_NAME, 0 },
    { DNSTT_MODE_SRV, DNSTT_SHAPE_HDR_NAME, 6 },
    { DNSTT_MODE_ATMA, DNSTT_SHAPE_RAW, 0 },
    { DNSTT_MODE_NAPTR, DNSTT_SHAPE_HDR_NAME, 7 },
    { DNSTT_MODE_KX, DNSTT_SHAPE_HDR_NAME, 2 },
    { DNSTT_MODE_CERT, DNSTT_SHAPE_HDR, 5 },
    { DNSTT_MODE_A6, DNSTT_SHAPE_HDR_NAME, 1 },
    { DNSTT_MODE_DNAME, DNSTT_SHAPE_NAME, 0 },
    { DNSTT_MODE_SINK, DNSTT_SHAPE_RAW, 0 },
    { DNSTT_MODE_APL, DNSTT_SHAPE_RAW, 0 },
    { DNSTT_MODE_DS, DNSTT_SHAPE_HDR, 4 },
    { DNSTT_MODE_SSHFP, DNSTT_SHAPE_HDR, 2 },
    { DNSTT_MODE_IPSECKEY, DNSTT_SHAPE_HDR, 3 },
    { DNSTT_MODE_RRSIG, DNSTT_SHAPE_HDR, 18 },
    { DNSTT_MODE_NSEC, DNSTT_SHAPE_NAME, 0 },
    { DNSTT_MODE_DHCID, DNSTT_SHAPE_HDR, 3 },
    { DNSTT_MODE_NSEC3, DNSTT_SHAPE_HDR, 5 },
    { DNSTT_MODE_NSEC3PARAM, DNSTT_SHAPE_HDR, 5 },
    { DNSTT_MODE_TLSA, DNSTT_SHAPE_HDR, 3 },
    { DNSTT_MODE_SMIMEA, DNSTT_SHAPE_HDR, 3 },
    { DNSTT_MODE_HIP, DNSTT_SHAPE_HDR, 2 },
    { DNSTT_MODE_NINFO, DNSTT_SHAPE_RAW, 0 },
    { DNSTT_MODE_CDS, DNSTT_SHAPE_HDR, 4 },
    { DNSTT_MODE_OPENPGPKEY, DNSTT_SHAPE_RAW, 0 },
    { DNSTT_MODE_SPF, DNSTT_SHAPE_TXTSTR, 0 },  /* character-string ala TXT */
    { DNSTT_MODE_TKEY, DNSTT_SHAPE_RAW, 0 },
};

int dnstt_mode_rshape(dnstt_mode mode, dnstt_rshape *shape, uint8_t *hdr, size_t *hdr_len) {
    for (size_t i = 0; i < sizeof MODE_SHAPES / sizeof *MODE_SHAPES; i++) {
        if (MODE_SHAPES[i].mode == mode) {
            *shape = MODE_SHAPES[i].shape;
            *hdr_len = MODE_SHAPES[i].hdr_len;
            memset(hdr, 0, *hdr_len);
            return 0;
        }
    }
    return -1;
}

/* Baca nama DNS (boleh berisi compression pointer) di posisi off.
 * Label-label ditulis ke labels sebagai rangkaian <len><bytes> diakhiri 0.
 * *consumed = byte yang terpakai di posisi asal (untuk RDATA). */
static int read_name(const uint8_t *w, size_t len, size_t off,
                     uint8_t *labels, size_t cap, size_t *consumed) {
    size_t o = off, out = 0, next = 0; int jumped = 0, jumps = 0;
    for (;;) {
        if (o >= len) return -1;
        uint8_t l = w[o];
        if (l == 0) { if (!jumped) next = o + 1; if (out + 1 > cap) return -1; labels[out++] = 0; break; }
        if ((l & 0xC0) == 0xC0) {
            if (o + 1 >= len || ++jumps > 10) return -1;
            if (!jumped) next = o + 2;
            o = ((size_t)(l & 0x3F) << 8) | w[o+1]; jumped = 1; continue;
        }
        if (l & 0xC0) return -1;
        if (o + 1 + l > len || out + 1 + l > cap) return -1;
        labels[out++] = l; memcpy(labels + out, w + o + 1, l); out += l;
        o += 1 + l;
    }
    *consumed = next - off;
    return (int)out;
}

/* Buang label-label suffix domain dari nama terexpand; gabungkan sisa
 * label menjadi satu string base32 lalu decode, tambahkan ke out. */
static int append_name_data(const uint8_t *labels, const char *domain,
                            uint8_t *out, size_t cap, size_t *total) {
    /* kumpulkan posisi tiap label */
    size_t pos[64]; int nlab = 0;
    for (size_t p = 0; labels[p] && nlab < 64; p += 1 + labels[p]) pos[nlab++] = p;
    /* hitung label domain */
    int dlab = 0; for (const char *p = domain; *p; p++) if (*p == '.') dlab++; if (domain[0]) dlab++;
    int keep = nlab > dlab ? nlab - dlab : 0;
    char enc[1024]; size_t e = 0;
    for (int i = 0; i < keep; i++) {
        uint8_t l = labels[pos[i]];
        if (e + l > sizeof enc) return -1;
        memcpy(enc + e, labels + pos[i] + 1, l); e += l;
    }
    if (e == 0) return 0;
    int d = base32_decode(enc, e, out + *total, cap - *total);
    if (d < 0) return -1;
    *total += (size_t)d;
    return 0;
}

/* Susun ulang potongan bernomor ala Tomato Tunnel (decodeAddrAnswers di
 * internal/slowdns/rrtype.go): tiap RDATA = [nomor][data...].
 * - Semua RDATA harus sepanjang `width` (4 untuk A, 16 untuk AAAA).
 * - Nomor harus < jumlah record; duplikat dibuang, lubang (nomor
 *   0..maks ada yang hilang) = rusak, -1. Maks 256 potong.
 * - AAAA: bila semua RDATA punya 12 byte awal yang sama DAN (prefix
 *   itu 0064:ff9b::/96 ATAU jumlah record >= 2), itu sintesis DNS64
 *   dari operator NAT64 — ambil 4 byte terakhir tiap record lalu
 *   perlakukan sebagai potongan A.
 * Hasil = data potongan berurutan (termasuk bantalan nol di potongan
 * terakhir; deframer downstream hanya memberi makan frame yang utuh,
 * jadi bantalan itu tidak pernah sampai ke KCP sebagai data). */
#define ADDR_CHUNK_MAX 256
static int reassemble_chunks(const uint8_t (*recs)[16], int nrec, int width,
                             uint8_t *out, size_t cap, size_t *total) {
    if (nrec <= 0 || nrec > ADDR_CHUNK_MAX) return -1;
    if (width == 16) {
        int same_prefix = 1;
        for (int i = 1; i < nrec; i++)
            if (memcmp(recs[0], recs[i], 12) != 0) { same_prefix = 0; break; }
        static const uint8_t wkp[12] = {0x00,0x64,0xff,0x9b,0,0,0,0,0,0,0,0};
        if (same_prefix && (memcmp(recs[0], wkp, 12) == 0 || nrec >= 2)) {
            uint8_t stripped[ADDR_CHUNK_MAX][16];
            for (int i = 0; i < nrec; i++) memcpy(stripped[i], recs[i] + 12, 4);
            return reassemble_chunks(stripped, nrec, 4, out, cap, total);
        }
    }
    int dlen = width - 1;
    /* Nomor harus < jumlah record (server menomori 0..k-1, k = jumlah
     * potong). Duplikat dibuang diam-diam (resolver boleh mengulang
     * record); yang tidak boleh ada adalah LUBANG: nomor 0..maks harus
     * lengkap, kalau ada yang hilang stream-nya rusak dan response
     * dibuang utuh (KCP kirim ulang). */
    uint8_t seen[ADDR_CHUNK_MAX] = {0};
    int max_seq = -1;
    for (int i = 0; i < nrec; i++) {
        int seq = recs[i][0];
        if (seq >= nrec) return -1;
        if (!seen[seq]) { seen[seq] = 1; if (seq > max_seq) max_seq = seq; }
    }
    for (int s = 0; s <= max_seq; s++) if (!seen[s]) return -1;
    if (*total + (size_t)(max_seq + 1) * (size_t)dlen > cap) return -1;
    for (int s = 0; s <= max_seq; s++) {
        for (int i = 0; i < nrec; i++) {
            if (recs[i][0] == s) { memcpy(out + *total, recs[i] + 1, (size_t)dlen); *total += (size_t)dlen; break; }
        }
    }
    return 0;
}

/* ===== Mode CAA (257, RFC 8659) + URI (256, RFC 7553) =====
 * Data tunnel TIDAK ditaruh mentah di RDATA: value CAA "issue" harus
 * berbentuk nama domain dan target URI harus URI ASCII yang sah,
 * kalau tidak resolver yang memvalidasi format bisa membuang
 * jawabannya. Encoding yang dipakai base32 huruf kecil (a-z2-7,
 * tanpa padding, codec yang sama dengan nama query):
 *   - selamat normalisasi huruf besar/kecil: decoder menerima dua
 *     kasusnya, jadi resolver yang mengubah kasus value/target
 *     tidak merusak data (base64url TIDAK selamat: kasusnya
 *     menentukan nilai, dan '_' tidak sah di label domain);
 *   - karakternya sah di label domain maupun segmen path URI.
 * Bentuk per RR (stream framed dipotong per RR, urutan RR = urutan
 * stream, sama seperti mode nama lain):
 *   CAA: flags=0, tag="issue",
 *        value = <base32 dipotong label <=63 dipisah '.'> ".x"
 *        (nama domain sah: label LDH, total <= 253, label terakhir
 *        huruf; kosong = ";" yang menurut RFC 8659 berarti tidak
 *        ada CA yang diizinkan — sah dan tidak membawa data).
 *   URI: priority=10, weight=1,
 *        target = "https://x/" <base32>   (URI sah; kosong =
 *        "https://x/"). Skema/host tidak menunjuk layanan nyata
 *        mana pun yang perlu dihubungi client — client hanya
 *        membaca path-nya.
 * Potongan per RR 145 byte -> 232 karakter base32: value CAA
 * terpanjang 63.63.63.43.x = 237 karakter (di bawah batas domain
 * 253 dengan margin), target URI terpanjang 242 karakter. URI
 * secara sintaks boleh lebih panjang dalam satu RR, tapi potongan
 * sebesar ini menjaga tiap RDATA tetap dalam ukuran yang wajar
 * untuk validator resolver; kapasitas jujurnya dihitung
 * dnstt_server_mode_capacity dari encoder ini sendiri.
 * Decoder juga menerima bentuk lama (header + byte mentah) HANYA
 * bila value/target jelas bukan bentuk baru (kosong atau diawali
 * byte framing < 0x20): server lama yang belum diperbarui tetap
 * bisa diajak bicara mode ini oleh client baru. Server baru tidak
 * pernah mengirim bentuk mentah itu. Bentuk baru yang rusak
 * (diawali karakter base32 tapi tidak sah) ditolak, bukan ditebak. */
#define TEXT_CHUNK_BYTES 145   /* 145 byte -> 232 char base32 */
static int ci_eq(const uint8_t *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        char ca = (char)a[i], cb = b[i];
        if (ca >= 'A' && ca <= 'Z') ca += 32;
        if (cb >= 'A' && cb <= 'Z') cb += 32;
        if (ca != cb) return 0;
    }
    return 1;
}
static int is_b32_char(uint8_t c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '2' && c <= '7');
}
/* Decode teks base32 (tanpa pemisah) tambahkan ke out. */
static int append_b32_text(const char *enc, size_t enc_len,
                           uint8_t *out, size_t cap, size_t *total) {
    if (enc_len == 0) return 0;
    int d = base32_decode(enc, enc_len, out + *total, cap - *total);
    if (d < 0) return -1;
    *total += (size_t)d;
    return 0;
}
/* Ekstrak satu RR CAA. 0 = OK, -1 = rusak. */
static int extract_caa_rr(const uint8_t *wire, size_t rd, size_t rdlen,
                          uint8_t *out, size_t out_cap, size_t *total) {
    if (rdlen < 2) return -1;
    size_t taglen = wire[rd + 1];
    if (taglen < 1 || taglen > 15 || rdlen < 2 + taglen) return -1;
    const uint8_t *val = wire + rd + 2 + taglen;
    size_t vlen = rdlen - 2 - taglen;
    if (taglen == 5 && ci_eq(wire + rd + 2, "issue", 5)) {
        if (vlen == 1 && val[0] == ';') return 0;      /* kosong, sah */
        if (vlen >= 3 && is_b32_char(val[0])) {  /* label boleh diawali angka 2-7 */
            /* bentuk baru: label-label base32 + label terakhir "x" */
            if (vlen > 253) return -1;
            if (val[vlen - 2] != '.' || !(val[vlen - 1] == 'x' || val[vlen - 1] == 'X'))
                return -1;
            char enc[256]; size_t e = 0, lab = 0;
            for (size_t i = 0; i + 2 < vlen; i++) {
                if (val[i] == '.') {
                    if (lab == 0 || lab > 63) return -1;
                    lab = 0;
                } else if (is_b32_char(val[i])) {
                    if (++lab > 63 || e >= sizeof enc) return -1;
                    enc[e++] = (char)val[i];
                } else return -1;
            }
            if (lab == 0 || lab > 63) return -1;
            return append_b32_text(enc, e, out, out_cap, total);
        }
    }
    /* bentuk lama server belum diperbarui: value mentah diawali byte
     * framing kecil (atau kosong). Selain itu rusak: tolak. */
    if (vlen == 0 || val[0] < 0x20) {
        if (*total + vlen > out_cap) return -1;
        memcpy(out + *total, val, vlen); *total += vlen;
        return 0;
    }
    return -1;
}
/* Ekstrak satu RR URI. 0 = OK, -1 = rusak. */
static int extract_uri_rr(const uint8_t *wire, size_t rd, size_t rdlen,
                          uint8_t *out, size_t out_cap, size_t *total) {
    if (rdlen < 4) return -1;
    const uint8_t *tgt = wire + rd + 4;
    size_t tlen = rdlen - 4;
    static const char PREFIX[] = "https://x/";
    if (tlen >= sizeof PREFIX - 1 && ci_eq(tgt, PREFIX, sizeof PREFIX - 1)) {
        char enc[512]; size_t e = 0;
        for (size_t i = sizeof PREFIX - 1; i < tlen; i++) {
            if (!is_b32_char(tgt[i]) || e >= sizeof enc) return -1;
            enc[e++] = (char)tgt[i];
        }
        return append_b32_text(enc, e, out, out_cap, total);
    }
    if (tlen == 0 || tgt[0] < 0x20) {          /* bentuk lama, lihat CAA */
        if (*total + tlen > out_cap) return -1;
        memcpy(out + *total, tgt, tlen); *total += tlen;
        return 0;
    }
    return -1;
}
/* Bangun RDATA CAA/URI untuk satu potongan stream (<= TEXT_CHUNK_BYTES).
 * Mengembalikan panjang RDATA / -1. */
static int build_text_rdata(dnstt_mode mode, const uint8_t *chunk, size_t clen,
                            uint8_t *rdata, size_t cap) {
    char enc[TEXT_CHUNK_BYTES * 8 / 5 + 8];
    int enc_len = base32_encode(chunk, clen, enc, sizeof enc);
    if (enc_len < 0) return -1;
    size_t r = 0;
    if (mode == DNSTT_MODE_CAA) {
        if (cap < 7 + 1) return -1;
        rdata[r++] = 0; rdata[r++] = 5;
        memcpy(rdata + r, "issue", 5); r += 5;
        if (enc_len == 0) { rdata[r++] = ';'; return (int)r; }
        for (int i = 0; i < enc_len; i += 63) {
            int c = enc_len - i > 63 ? 63 : enc_len - i;
            if (i && r + 1 > cap) return -1;
            if (i) rdata[r++] = '.';
            if (r + (size_t)c > cap) return -1;
            memcpy(rdata + r, enc + i, (size_t)c); r += (size_t)c;
        }
        if (r + 2 > cap) return -1;
        rdata[r++] = '.'; rdata[r++] = 'x';
        return (int)r;
    }
    /* URI */
    static const char PREFIX[] = "https://x/";
    if (cap < 4 + sizeof PREFIX - 1 + (size_t)enc_len) return -1;
    rdata[r++] = 0; rdata[r++] = 10;           /* priority */
    rdata[r++] = 0; rdata[r++] = 1;            /* weight */
    memcpy(rdata + r, PREFIX, sizeof PREFIX - 1); r += sizeof PREFIX - 1;
    memcpy(rdata + r, enc, (size_t)enc_len); r += (size_t)enc_len;
    return (int)r;
}

/* Ekstrak satu RR mode generik baru (bentuk dari tabel) ke stream.
 * Mengembalikan 0 bila OK, -1 bila RDATA rusak. Sisa byte setelah nama
 * (mis. bitmap NSEC) diabaikan — client hanya membaca nama datanya. */
static int extract_generic_rr(const uint8_t *wire, size_t len, size_t rd, size_t rdlen,
                              dnstt_rshape shape, size_t hdr_len, const char *domain,
                              uint8_t *out, size_t out_cap, size_t *total) {
    switch (shape) {
    case DNSTT_SHAPE_TXTSTR: {
        /* Rangkaian <len byte><string> seperti TXT: gabungkan semua
         * string. Panjang yang melampaui RDATA = rusak, ditolak. */
        size_t o = rd, end = rd + rdlen;
        while (o < end) {
            uint8_t l = wire[o++];
            if (o + l > end || *total + l > out_cap) return -1;
            memcpy(out + *total, wire + o, l); *total += l; o += l;
        }
        return 0;
    }
    case DNSTT_SHAPE_RAW:
        if (*total + rdlen > out_cap) return -1;
        memcpy(out + *total, wire + rd, rdlen); *total += rdlen;
        return 0;
    case DNSTT_SHAPE_HDR:
        if (rdlen < hdr_len) return -1;
        if (*total + rdlen - hdr_len > out_cap) return -1;
        memcpy(out + *total, wire + rd + hdr_len, rdlen - hdr_len);
        *total += rdlen - hdr_len;
        return 0;
    case DNSTT_SHAPE_NAME:
    case DNSTT_SHAPE_HDR_NAME: {
        size_t off = rd + (shape == DNSTT_SHAPE_HDR_NAME ? hdr_len : 0);
        uint8_t labels[1024]; size_t cons = 0;
        if (read_name(wire, len, off, labels, sizeof labels, &cons) < 0) return -1;
        return append_name_data(labels, domain, out, out_cap, total);
    }
    case DNSTT_SHAPE_NAME2:
    case DNSTT_SHAPE_HDR_NAME2: {
        size_t off = rd + (shape == DNSTT_SHAPE_HDR_NAME2 ? hdr_len : 0);
        for (int h = 0; h < 2; h++) {
            uint8_t labels[1024]; size_t cons = 0;
            if (read_name(wire, len, off, labels, sizeof labels, &cons) < 0) return -1;
            if (append_name_data(labels, domain, out, out_cap, total) < 0) return -1;
            off += cons;
        }
        return 0;
    }
    default:
        return -1;
    }
}

int dnstt_extract_downstream(const uint8_t *wire, size_t len, const char *domain,
                             dnstt_mode mode, uint8_t *out, size_t out_cap) {
    if (mode == DNSTT_MODE_TXT || mode == DNSTT_MODE_ATXT)
        return dnstt_extract_txt_payload(wire, len, domain, out, out_cap);
    if (len < 12) return -1;
    if (!(wire[2] & 0x80)) return 0;
    if ((wire[3] & 0x0F) != 0) return 0;
    int qd = (wire[4] << 8) | wire[5];
    int an = (wire[6] << 8) | wire[7];
    uint16_t want = dnstt_mode_qtype(mode);
    int chunked = dnstt_mode_chunked(mode);
    int width = chunked ? (mode == DNSTT_MODE_AAAA ? 16 : 4) : 0;
    uint8_t chunks[ADDR_CHUNK_MAX][16];
    int nchunk = 0;
    size_t o = 12, total = 0;
    for (int i = 0; i < qd; i++) { if (skip_name(wire, len, &o) < 0 || o + 4 > len) return -1; o += 4; }
    for (int i = 0; i < an; i++) {
        if (skip_name(wire, len, &o) < 0 || o + 10 > len) return -1;
        int type = (wire[o] << 8) | wire[o+1];
        size_t rdlen = ((size_t)wire[o+8] << 8) | wire[o+9];
        size_t rd = o + 10;
        if (rd + rdlen > len) return -1;
        if (type == want) {
            if (chunked) {
                /* A/AAAA: kumpulkan dulu, susun ulang setelah loop
                 * (resolver boleh mengacak urutan / membuang duplikat). */
                if (rdlen != (size_t)width || nchunk >= ADDR_CHUNK_MAX) return -1;
                memcpy(chunks[nchunk], wire + rd, (size_t)width);
                nchunk++;
            } else if (mode == DNSTT_MODE_NULL) {
                /* QTYPE 10: RDATA = byte mentah, langsung stream. */
                if (total + rdlen > out_cap) return -1;
                memcpy(out + total, wire + rd, rdlen); total += rdlen;
            } else if (mode == DNSTT_MODE_DNSKEY) {
                /* QTYPE 48: 4 byte header (flags/protocol/algorithm)
                 * diabaikan, sisanya byte mentah. */
                if (rdlen < 4) return -1;
                if (total + rdlen - 4 > out_cap) return -1;
                memcpy(out + total, wire + rd + 4, rdlen - 4); total += rdlen - 4;
            } else if (mode == DNSTT_MODE_SVCB || mode == DNSTT_MODE_HTTPS) {
                /* QTYPE 64/65: priority(2) + nama target base32. */
                if (rdlen < 2) return -1;
                uint8_t labels[1024]; size_t cons = 0;
                if (read_name(wire, len, rd + 2, labels, sizeof labels, &cons) < 0) return -1;
                if (append_name_data(labels, domain, out, out_cap, &total) < 0) return -1;
            } else if (mode == DNSTT_MODE_SOA) {
                uint8_t labels[1024]; size_t cons = 0, p = rd;
                if (read_name(wire, len, p, labels, sizeof labels, &cons) < 0) return -1;
                if (append_name_data(labels, domain, out, out_cap, &total) < 0) return -1;
                p += cons;
                if (read_name(wire, len, p, labels, sizeof labels, &cons) < 0) return -1;
                if (append_name_data(labels, domain, out, out_cap, &total) < 0) return -1;
                /* 20 byte angka SOA (serial dll) diabaikan: belum terbukti membawa data. */
            } else if (mode == DNSTT_MODE_NS || mode == DNSTT_MODE_MD ||
                       mode == DNSTT_MODE_MF || mode == DNSTT_MODE_CNAME) {
                /* NS / MD / MF / CNAME: satu nama di RDATA */
                uint8_t labels[1024]; size_t cons = 0;
                if (read_name(wire, len, rd, labels, sizeof labels, &cons) < 0) return -1;
                if (append_name_data(labels, domain, out, out_cap, &total) < 0) return -1;
            } else if (mode == DNSTT_MODE_CAA) {
                if (extract_caa_rr(wire, rd, rdlen, out, out_cap, &total) < 0) return -1;
            } else if (mode == DNSTT_MODE_URI) {
                if (extract_uri_rr(wire, rd, rdlen, out, out_cap, &total) < 0) return -1;
            } else {
                /* Mode generik baru (MX/PTR/dsb): bentuk RDATA dari tabel. */
                dnstt_rshape shape; uint8_t hdr[18]; size_t hdr_len = 0;
                if (dnstt_mode_rshape(mode, &shape, hdr, &hdr_len) != 0) return -1;
                if (extract_generic_rr(wire, len, rd, rdlen, shape, hdr_len, domain, out, out_cap, &total) < 0) return -1;
            }
        }
        o = rd + rdlen;
    }
    if (chunked) {
        if (nchunk == 0) return 0;
        if (reassemble_chunks(chunks, nchunk, width, out, out_cap, &total) < 0) return -1;
    }
    return (int)total;
}

int dnstt_decode_downstream_mode(const uint8_t *payload, size_t len, dnstt_mode mode,
                                 void (*cb)(const uint8_t *, size_t, void *), void *ctx) {
    if (!dnstt_mode_framed(mode)) {
        if (len == 0) return 0;
        cb(payload, len, ctx);   /* stream mentah = satu potongan paket */
        return 1;
    }
    return dnstt_decode_downstream(payload, len, cb, ctx);
}

/* Lewati nama DNS (tanpa compression pointer) / dengan pointer di response. */
static int skip_name(const uint8_t *w, size_t len, size_t *o) {
    for (;;) {
        if (*o >= len) return -1;
        uint8_t l = w[*o];
        if (l == 0) { (*o)++; return 0; }
        if ((l & 0xC0) == 0xC0) { *o += 2; return *o <= len ? 0 : -1; }
        *o += 1 + l;
    }
}

/* ================= Sisi server (Tahap 8) ================= */

/* Baca nama di wire (tanpa pointer; query normal) -> label mentah
 * <len><bytes>...<0> di labels; *wire_len = byte terpakai. */
static int parse_name_labels(const uint8_t *w, size_t len, size_t off,
                             uint8_t *labels, size_t cap, size_t *wire_len) {
    size_t o = off, out = 0;
    for (;;) {
        if (o >= len) return -1;
        uint8_t l = w[o];
        if (l == 0) { if (out + 1 > cap) return -1; labels[out++] = 0; *wire_len = o + 1 - off; return (int)out; }
        if (l & 0xC0) return -1;
        if (o + 1 + l > len || out + 1 + l > cap) return -1;
        labels[out++] = l; memcpy(labels + out, w + o + 1, l); out += l;
        o += 1 + l;
    }
}

static int label_eq_ci(const uint8_t *a, const uint8_t *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        char ca = a[i], cb = b[i];
        if (ca >= 'A' && ca <= 'Z') ca += 32;
        if (cb >= 'A' && cb <= 'Z') cb += 32;
        if (ca != cb) return 0;
    }
    return 1;
}

int dnstt_server_parse_query(const uint8_t *wire, size_t len, const char *domain,
                             int max_udp, uint16_t want_qtype, dnstt_query_info *qi) {
    /* max_udp sengaja tidak dipakai lagi: dulu query dengan EDNS <
     * max_udp ditolak FORMERR, padahal ukuran EDNS requester tidak
     * ada hubungannya dengan -mtu server — anggaran response di
     * send_record sudah menyesuaikan requester_payload, jadi
     * pemeriksaan itu hanya membuat server rapuh terhadap resolver
     * yang mengiklankan < 932. Parameter dipertahankan untuk API. */
    (void)max_udp;
    memset(qi, 0, sizeof *qi);
    qi->requester_payload = 512;
    if (len < 12) return -1;
    qi->id = (wire[0] << 8) | wire[1];
    qi->flags = (wire[2] << 8) | wire[3];
    if (qi->flags & 0x8000) return -2;               /* QR=1: bukan query */
    int qd = (wire[4] << 8) | wire[5];
    int an = (wire[6] << 8) | wire[7];
    int ns = (wire[8] << 8) | wire[9];
    int ar = (wire[10] << 8) | wire[11];
    size_t o = 12;
    /* --- question pertama (untuk digema & diperiksa) --- */
    uint8_t labels[512];
    size_t name_wlen = 0;
    if (qd >= 1) {
        if (parse_name_labels(wire, len, o, labels, sizeof labels, &name_wlen) < 0) return -1;
        if (o + name_wlen + 4 > len) return -1;
        qi->qtype = (wire[o + name_wlen] << 8) | wire[o + name_wlen + 1];
        qi->qclass = (wire[o + name_wlen + 2] << 8) | wire[o + name_wlen + 3];
        qi->question_len = name_wlen + 4;
        if (qi->question_len > sizeof qi->question) return -1;
        memcpy(qi->question, wire + o, qi->question_len);
        qi->qname_wire_len = name_wlen;
    }
    /* lewati sisa question + answer/authority untuk mencapai additional */
    size_t p = o;
    for (int i = 0; i < qd; i++) { if (skip_name(wire, len, &p) < 0 || p + 4 > len) return -1; p += 4; }
    for (int i = 0; i < an + ns; i++) {
        if (skip_name(wire, len, &p) < 0 || p + 10 > len) return -1;
        size_t rd = ((size_t)wire[p + 8] << 8) | wire[p + 9];
        p += 10 + rd; if (p > len) return -1;
    }
    /* --- scan additional untuk OPT --- */
    int opt_count = 0, opt_version = 0;
    for (int i = 0; i < ar; i++) {
        if (skip_name(wire, len, &p) < 0 || p + 10 > len) return -1;
        int type = (wire[p] << 8) | wire[p + 1];
        if (type == 41) {
            opt_count++;
            qi->has_opt = 1;
            qi->requester_payload = (wire[p + 2] << 8) | wire[p + 3];
            opt_version = wire[p + 5];   /* TTL: [ext-rcode][version][flags] */
        }
        size_t rd = ((size_t)wire[p + 8] << 8) | wire[p + 9];
        p += 10 + rd; if (p > len) return -1;
    }
    /* Urutan pemeriksaan meniru responseFor Go. */
    if (opt_count > 1) { qi->rcode = 1; return 0; }                    /* FORMERR */
    if (qi->has_opt && opt_version != 0) { qi->rcode = 16; qi->badvers = 1; return 0; }
    if (qi->requester_payload < 512) qi->requester_payload = 512;
    if (qd != 1) { qi->rcode = 1; return 0; }                          /* FORMERR */
    /* suffix domain? bandingkan label per label dari belakang */
    size_t lpos[64]; int nlab = 0;
    for (size_t q = 0; labels[q] && nlab < 64; q += 1 + labels[q]) lpos[nlab++] = q;
    char dbuf[256]; size_t dl = strlen(domain);
    if (dl >= sizeof dbuf) return -1;
    memcpy(dbuf, domain, dl + 1);
    while (dl > 0 && dbuf[dl - 1] == '.') dbuf[--dl] = 0;
    uint8_t dlabels[256]; size_t doff[64]; int dlab = 0; size_t dpos = 0;
    for (size_t q = 0; q < dl && dlab < 64; ) {
        const char *dot = strchr(dbuf + q, '.');
        size_t l = dot ? (size_t)(dot - (dbuf + q)) : dl - q;
        dlabels[dpos] = (uint8_t)l; memcpy(dlabels + dpos + 1, dbuf + q, l);
        doff[dlab++] = dpos; dpos += 1 + l;
        q += l + 1; if (!dot) break;
    }
    if (nlab >= dlab) {
        int ok = 1;
        for (int i = 0; i < dlab; i++) {
            const uint8_t *a = labels + lpos[nlab - dlab + i];
            const uint8_t *b = dlabels + doff[i];
            if (a[0] != b[0] || !label_eq_ci(a + 1, b + 1, a[0])) { ok = 0; break; }
        }
        qi->is_ours = ok;
    }
    if (!qi->is_ours) { qi->rcode = 3; return 0; }                     /* NXDOMAIN */
    /* Marker datagram v2: label data TERAKHIR persis "d0" (panjang 2,
     * case-insensitive). '0' tidak ada di alfabet base32, jadi query
     * KCP normal tidak mungkin mengandung label ini. Label itu
     * dikecualikan dari penggabungan base32 di bawah. */
    int ndata = nlab - dlab;
    if (ndata > 0) {
        const uint8_t *last = labels + lpos[ndata - 1];
        if (last[0] == 2 && label_eq_ci(last + 1, (const uint8_t *)"d0", 2)) {
            qi->is_dgram = 1;
            ndata--;
        }
    }
    /* offset wire suffix domain di dalam nama question (dihitung atas
     * SEMUA label sebelum domain, termasuk "d0" bila ada — suffix
     * domain mulai sesudah label itu). */
    qi->domain_wire_off = 0;
    for (int i = 0; i < nlab - dlab; i++) qi->domain_wire_off += 1 + labels[lpos[i]];
    if ((qi->flags >> 11) & 0xF) { qi->rcode = 4; return 0; }          /* NOTIMPL opcode */
    if (want_qtype != 0 && qi->qtype != want_qtype) { qi->rcode = 3; return 0; }
    /* auto: QTYPE yang dikenal dipetakan ke mode (16=TXT, 28=AAAA asli,
     * 10=NULL, 48=DNSKEY, 64=SVCB, 65=HTTPS, 1..6=mode HC); yang lain
     * -> NXDOMAIN. ATXT TIDAK ada di peta ini: query AAAA dalam mode
     * auto dijawab AAAA asli; ATXT hanya bila server dijalankan dengan
     * mode tetap atxt (want_qtype = 28). */
    if (want_qtype == 0) {
        dnstt_mode m;
        if (dnstt_mode_from_qtype(qi->qtype, &m) != 0) { qi->rcode = 3; return 0; }
    }
    /* gabungkan label prefix -> base32 -> payload ("d0" sudah
     * dikecualikan dari ndata bila is_dgram). */
    char enc[2048]; size_t e = 0;
    for (int i = 0; i < ndata; i++) {
        uint8_t l = labels[lpos[i]];
        if (e + l > sizeof enc) { qi->rcode = 3; return 0; }
        memcpy(enc + e, labels + lpos[i] + 1, l); e += l;
    }
    int dec = base32_decode(enc, e, qi->payload, sizeof qi->payload);
    if (dec < 0) { qi->rcode = 3; return 0; }                          /* NXDOMAIN base32 */
    qi->payload_len = (size_t)dec;
    return 0;
}

/* Tulis satu RR jawaban (nama = pointer ke question) di *o. */
static int write_rr(uint8_t *out, size_t cap, size_t *o, uint16_t type, uint16_t class_,
                    const uint8_t *rdata, size_t rdlen) {
    if (*o + 12 + rdlen > cap) return -1;
    out[(*o)++] = 0xC0; out[(*o)++] = 0x0C;
    out[(*o)++] = (uint8_t)(type >> 8); out[(*o)++] = (uint8_t)type;
    out[(*o)++] = (uint8_t)(class_ >> 8); out[(*o)++] = (uint8_t)class_;
    out[(*o)++] = 0; out[(*o)++] = 0; out[(*o)++] = 0; out[(*o)++] = 60; /* TTL 60 */
    out[(*o)++] = (uint8_t)(rdlen >> 8); out[(*o)++] = (uint8_t)rdlen;
    memcpy(out + *o, rdata, rdlen); *o += rdlen;
    return 0;
}

static int write_opt(uint8_t *out, size_t cap, size_t *o, uint32_t ttl) {
    if (*o + 11 > cap) return -1;
    out[(*o)++] = 0;
    out[(*o)++] = 0; out[(*o)++] = 41;
    out[(*o)++] = 0x10; out[(*o)++] = 0x00;              /* class 4096 */
    out[(*o)++] = (uint8_t)(ttl >> 24); out[(*o)++] = (uint8_t)(ttl >> 16);
    out[(*o)++] = (uint8_t)(ttl >> 8); out[(*o)++] = (uint8_t)ttl;
    out[(*o)++] = 0; out[(*o)++] = 0;
    return 0;
}

static int write_header(uint8_t *out, size_t cap, size_t *o, const dnstt_query_info *qi,
                        uint16_t flags, int ancount) {
    if (cap < 12 + qi->question_len) return -1;
    size_t p = 0;
    out[p++] = (uint8_t)(qi->id >> 8); out[p++] = (uint8_t)qi->id;
    out[p++] = (uint8_t)(flags >> 8); out[p++] = (uint8_t)flags;
    out[p++] = 0; out[p++] = 1;                          /* QDCOUNT */
    out[p++] = (uint8_t)(ancount >> 8); out[p++] = (uint8_t)ancount;
    out[p++] = 0; out[p++] = 0;
    out[p++] = 0; out[p++] = qi->has_opt ? 1 : 0;        /* ARCOUNT */
    memcpy(out + p, qi->question, qi->question_len); p += qi->question_len;
    *o = p;
    return 0;
}

/* Bangun nama RDATA berisi data base32: potongan <= chunk_chars karakter
 * (kelipatan 8 agar tiap nama terdekode mandiri), label <=63, diakhiri
 * suffix domain dari question. Mengembalikan byte terpakai / -1. */
#define HOST_CHUNK_BYTES 115   /* 115 byte -> 184 char base32 (kelipatan 8) */
static int build_data_name(const char *enc, size_t enc_len, const dnstt_query_info *qi,
                           uint8_t *out, size_t cap, size_t *used) {
    size_t o = 0; size_t i = 0;
    while (i < enc_len) {
        size_t chunk = enc_len - i > 63 ? 63 : enc_len - i;
        if (o + 1 + chunk > cap) return -1;
        out[o++] = (uint8_t)chunk; memcpy(out + o, enc + i, chunk); o += chunk; i += chunk;
    }
    size_t suffix = qi->qname_wire_len - qi->domain_wire_off;
    if (o + suffix > cap) return -1;
    memcpy(out + o, qi->question + qi->domain_wire_off, suffix); o += suffix;
    *used = o;
    return 0;
}

int dnstt_server_build_response(const dnstt_query_info *qi, dnstt_mode mode,
                                const uint8_t *payload, size_t plen,
                                uint8_t *out, size_t out_cap) {
    uint16_t qtype = dnstt_mode_qtype(mode);
    /* atxt: pertanyaan AAAA dijawab record TXT (16) — body tetap format TXT */
    if (mode == DNSTT_MODE_ATXT) qtype = 16;
    /* Mode generik baru: bentuk RDATA dari tabel (dipakai di bawah). */
    dnstt_rshape gshape = DNSTT_SHAPE_NONE; uint8_t ghdr[18]; size_t ghdr_len = 0;
    int is_generic = (dnstt_mode_rshape(mode, &gshape, ghdr, &ghdr_len) == 0);
    /* hitung jumlah RR dulu */
    char enc[8192]; int enc_len = 0;
    int ancount;
    if (mode == DNSTT_MODE_TXT || mode == DNSTT_MODE_ATXT) ancount = 1;
    else if (mode == DNSTT_MODE_A) ancount = plen == 0 ? 0 : (int)((plen + 2) / 3);
    else if (mode == DNSTT_MODE_AAAA) ancount = plen == 0 ? 0 : (int)((plen + 14) / 15);
    else if (mode == DNSTT_MODE_NULL || mode == DNSTT_MODE_DNSKEY) ancount = 1;
    else if (mode == DNSTT_MODE_CAA || mode == DNSTT_MODE_URI)
        ancount = plen == 0 ? 1 : (int)((plen + TEXT_CHUNK_BYTES - 1) / TEXT_CHUNK_BYTES);
    else if (is_generic) {
        if (gshape == DNSTT_SHAPE_RAW || gshape == DNSTT_SHAPE_HDR || gshape == DNSTT_SHAPE_TXTSTR) {
            ancount = 1;
        } else {
            enc_len = base32_encode(payload, plen, enc, sizeof enc);
            if (enc_len < 0) return -1;
            int per_name = HOST_CHUNK_BYTES * 8 / 5;         /* 184 char */
            int names = enc_len == 0 ? 1 : (enc_len + per_name - 1) / per_name;
            ancount = (gshape == DNSTT_SHAPE_NAME2 || gshape == DNSTT_SHAPE_HDR_NAME2)
                        ? (names + 1) / 2 : names;
        }
    }
    else {
        enc_len = base32_encode(payload, plen, enc, sizeof enc);
        if (enc_len < 0) return -1;
        int per_name = HOST_CHUNK_BYTES * 8 / 5;         /* 184 char */
        int names = enc_len == 0 ? 1 : (enc_len + per_name - 1) / per_name;
        ancount = mode == DNSTT_MODE_SOA ? (names + 1) / 2 : names;
    }
    size_t o = 0;
    if (write_header(out, out_cap, &o, qi, 0x8400, ancount) < 0) return -1;
    if (mode == DNSTT_MODE_TXT || mode == DNSTT_MODE_ATXT) {
        if (plen > 4100) return -1;
        uint8_t rdata[4200]; size_t r = 0;
        if (plen == 0) { rdata[r++] = 0; }
        size_t rem = plen; const uint8_t *pp = payload;
        while (rem > 0) { size_t c = rem > 255 ? 255 : rem; rdata[r++] = (uint8_t)c; memcpy(rdata + r, pp, c); r += c; pp += c; rem -= c; }
        if (write_rr(out, out_cap, &o, qtype, qi->qclass, rdata, r) < 0) return -1;
    } else if (mode == DNSTT_MODE_A || mode == DNSTT_MODE_AAAA) {
        /* Potongan bernomor ala Tomato Tunnel: tiap record = [nomor][data],
         * A: 3 byte data, AAAA: 15 byte data; potongan terakhir dibantali
         * nol (client membuang bantalan itu lewat deframer). */
        size_t step = mode == DNSTT_MODE_A ? 3 : 15;
        for (size_t i = 0, seq = 0; i < plen; i += step, seq++) {
            if (seq >= 256) return -1;   /* nomor potong 1 byte: maks 256 */
            uint8_t ip[16] = {0};
            size_t c = plen - i > step ? step : plen - i;
            ip[0] = (uint8_t)seq;
            memcpy(ip + 1, payload + i, c);
            if (write_rr(out, out_cap, &o, qtype, qi->qclass, ip, step + 1) < 0) return -1;
        }
    } else if (mode == DNSTT_MODE_NULL) {
        /* QTYPE 10: RDATA = byte mentah stream. */
        if (write_rr(out, out_cap, &o, qtype, qi->qclass, payload, plen) < 0) return -1;
    } else if (mode == DNSTT_MODE_DNSKEY) {
        /* QTYPE 48: 4 byte header nol + byte mentah stream. */
        uint8_t rdata[8192 + 4];
        if (plen + 4 > sizeof rdata) return -1;
        memset(rdata, 0, 4);
        memcpy(rdata + 4, payload, plen);
        if (write_rr(out, out_cap, &o, qtype, qi->qclass, rdata, plen + 4) < 0) return -1;
    } else if (mode == DNSTT_MODE_SVCB || mode == DNSTT_MODE_HTTPS) {
        /* QTYPE 64/65: priority(2) = 0 + nama target berisi data base32. */
        int per_name = HOST_CHUNK_BYTES * 8 / 5;
        int names = enc_len == 0 ? 1 : (enc_len + per_name - 1) / per_name;
        for (int n = 0; n < names; n++) {
            uint8_t rdata[512 + 2]; size_t used;
            size_t st = (size_t)n * per_name;
            size_t cl = (size_t)enc_len - st > (size_t)per_name ? (size_t)per_name : (size_t)enc_len - st;
            if (enc_len == 0) cl = 0;
            rdata[0] = 0; rdata[1] = 0;                  /* priority 0 = AliasMode */
            if (build_data_name(enc + st, cl, qi, rdata + 2, sizeof rdata - 2, &used) < 0) return -1;
            if (write_rr(out, out_cap, &o, qtype, qi->qclass, rdata, used + 2) < 0) return -1;
        }
    } else if (mode == DNSTT_MODE_SOA) {
        int per_name = HOST_CHUNK_BYTES * 8 / 5;
        int total_names = enc_len == 0 ? 1 : (enc_len + per_name - 1) / per_name;
        for (int n = 0; n < total_names; n += 2) {
            uint8_t rdata[1024]; size_t r = 0; size_t used;
            for (int half = 0; half < 2; half++) {
                int idx = n + half;
                size_t st = (size_t)idx * per_name;
                size_t cl = 0;
                if (st < (size_t)enc_len) cl = (size_t)enc_len - st > (size_t)per_name ? (size_t)per_name : (size_t)enc_len - st;
                if (build_data_name(enc + st, cl, qi, rdata + r, sizeof rdata - r, &used) < 0) return -1;
                r += used;
            }
            memset(rdata + r, 0, 20); r += 20;           /* angka SOA: diabaikan client */
            if (write_rr(out, out_cap, &o, qtype, qi->qclass, rdata, r) < 0) return -1;
        }
    } else if (mode == DNSTT_MODE_CAA || mode == DNSTT_MODE_URI) {
        /* Satu RR per potongan stream; RDATA sah RFC (lihat codec di atas). */
        int chunks = plen == 0 ? 1 : (int)((plen + TEXT_CHUNK_BYTES - 1) / TEXT_CHUNK_BYTES);
        for (int n = 0; n < chunks; n++) {
            uint8_t rdata[512];
            size_t st = (size_t)n * TEXT_CHUNK_BYTES;
            size_t cl = plen - st > TEXT_CHUNK_BYTES ? TEXT_CHUNK_BYTES : plen - st;
            if (plen == 0) cl = 0;
            int rl = build_text_rdata(mode, payload + st, cl, rdata, sizeof rdata);
            if (rl < 0) return -1;
            if (write_rr(out, out_cap, &o, qtype, qi->qclass, rdata, (size_t)rl) < 0) return -1;
        }
    } else if (is_generic) {
        /* Mode generik baru (MX/PTR/dsb): RDATA sesuai bentuk tabel. */
        if (gshape == DNSTT_SHAPE_TXTSTR) {
            /* RDATA = rangkaian character-string <=255 byte, persis
             * TXT (SPF). Kosong = satu string kosong, sama seperti TXT. */
            if (plen > 4100) return -1;
            uint8_t rdata[4200]; size_t r = 0;
            if (plen == 0) { rdata[r++] = 0; }
            size_t rem = plen; const uint8_t *pp = payload;
            while (rem > 0) { size_t c = rem > 255 ? 255 : rem; rdata[r++] = (uint8_t)c; memcpy(rdata + r, pp, c); r += c; pp += c; rem -= c; }
            if (write_rr(out, out_cap, &o, qtype, qi->qclass, rdata, r) < 0) return -1;
        } else if (gshape == DNSTT_SHAPE_RAW) {
            /* RDATA = byte mentah stream. */
            if (write_rr(out, out_cap, &o, qtype, qi->qclass, payload, plen) < 0) return -1;
        } else if (gshape == DNSTT_SHAPE_HDR) {
            /* RDATA = header tetap + byte mentah stream. */
            uint8_t rdata[8192 + 18];
            if (plen + ghdr_len > sizeof rdata) return -1;
            memcpy(rdata, ghdr, ghdr_len);
            memcpy(rdata + ghdr_len, payload, plen);
            if (write_rr(out, out_cap, &o, qtype, qi->qclass, rdata, plen + ghdr_len) < 0) return -1;
        } else if (gshape == DNSTT_SHAPE_NAME || gshape == DNSTT_SHAPE_HDR_NAME) {
            /* RDATA = [header] + satu nama berisi data base32. */
            int per_name = HOST_CHUNK_BYTES * 8 / 5;
            int names = enc_len == 0 ? 1 : (enc_len + per_name - 1) / per_name;
            for (int n = 0; n < names; n++) {
                uint8_t rdata[512]; size_t used = 0;
                memcpy(rdata, ghdr, ghdr_len); used = ghdr_len;
                size_t st = (size_t)n * per_name;
                size_t cl = (size_t)enc_len - st > (size_t)per_name ? (size_t)per_name : (size_t)enc_len - st;
                if (enc_len == 0) cl = 0;
                size_t name_used;
                if (build_data_name(enc + st, cl, qi, rdata + used, sizeof rdata - used, &name_used) < 0) return -1;
                used += name_used;
                if (write_rr(out, out_cap, &o, qtype, qi->qclass, rdata, used) < 0) return -1;
            }
        } else { /* NAME2 / HDR_NAME2: [header] + dua nama berisi data base32 */
            int per_name = HOST_CHUNK_BYTES * 8 / 5;
            int total_names = enc_len == 0 ? 1 : (enc_len + per_name - 1) / per_name;
            for (int n = 0; n < total_names; n += 2) {
                uint8_t rdata[1024]; size_t r = 0;
                memcpy(rdata, ghdr, ghdr_len); r = ghdr_len;
                for (int half = 0; half < 2; half++) {
                    int idx = n + half;
                    size_t st = (size_t)idx * per_name;
                    size_t cl = 0;
                    if (st < (size_t)enc_len) cl = (size_t)enc_len - st > (size_t)per_name ? (size_t)per_name : (size_t)enc_len - st;
                    size_t used;
                    if (build_data_name(enc + st, cl, qi, rdata + r, sizeof rdata - r, &used) < 0) return -1;
                    r += used;
                }
                if (write_rr(out, out_cap, &o, qtype, qi->qclass, rdata, r) < 0) return -1;
            }
        }
    } else { /* NS / MD / MF / CNAME */
        int per_name = HOST_CHUNK_BYTES * 8 / 5;
        int names = enc_len == 0 ? 1 : (enc_len + per_name - 1) / per_name;
        for (int n = 0; n < names; n++) {
            uint8_t rdata[512]; size_t used;
            size_t st = (size_t)n * per_name;
            size_t cl = (size_t)enc_len - st > (size_t)per_name ? (size_t)per_name : (size_t)enc_len - st;
            if (enc_len == 0) cl = 0;
            if (build_data_name(enc + st, cl, qi, rdata, sizeof rdata, &used) < 0) return -1;
            if (write_rr(out, out_cap, &o, qtype, qi->qclass, rdata, used) < 0) return -1;
        }
    }
    if (qi->has_opt && write_opt(out, out_cap, &o, 0) < 0) return -1;
    return (int)o;
}

int dnstt_server_build_error(const dnstt_query_info *qi, uint8_t *out, size_t out_cap) {
    uint16_t flags = 0x8000 | (qi->is_ours ? 0x0400 : 0) | (qi->badvers ? 0 : (qi->rcode & 0xF));
    size_t o = 0;
    if (write_header(out, out_cap, &o, qi, flags, 0) < 0) return -1;
    if (qi->has_opt && write_opt(out, out_cap, &o, qi->badvers ? (1u << 24) : 0) < 0) return -1;
    return (int)o;
}

int dnstt_server_mode_capacity(dnstt_mode mode, int limit) {
    /* query sintetis nama terburuk persis Go: label 63,63,63,61 + root
     * = 255 oktet; domain sintetis = label terakhir (61) + root untuk
     * suffix RDATA. (Terverifikasi: kapasitas TXT 934 -> MTU 932, sama
     * dengan log "effective MTU 932" dnstt-server Go asli.) */
    static uint8_t payload[32768];
    dnstt_query_info qi;
    memset(&qi, 0, sizeof qi);
    size_t o = 0;
    int lens[4] = {63, 63, 63, 61};
    for (int i = 0; i < 4; i++) { qi.question[o++] = (uint8_t)lens[i]; memset(qi.question + o, 'a', (size_t)lens[i]); o += (size_t)lens[i]; }
    qi.question[o++] = 0;
    qi.qname_wire_len = o;
    qi.domain_wire_off = o - (1 + 61) - 1;                /* label 61 + root */
    qi.question[o++] = 0; qi.question[o++] = 16;
    qi.question[o++] = 0; qi.question[o++] = 1;
    qi.question_len = o;
    qi.qclass = 1; qi.has_opt = 1; qi.id = 0;
    uint8_t *wire = malloc(65536);
    if (!wire) return -1;
    int lo = 0, hi = 32768;
    while (lo + 1 < hi) {
        int mid = (lo + hi) / 2;
        int w = dnstt_server_build_response(&qi, mode, payload, (size_t)mid, wire, 65536);
        if (w >= 0 && w <= limit) lo = mid; else hi = mid;
    }
    free(wire);
    return lo;
}

int dnstt_server_mode_mtu(dnstt_mode mode, int max_udp, int requester_payload) {
    switch (mode) {
    /* TXT/ATXT: MTU = kapasitas - 4 (bukan - 2). Anggaran response TXT
     * = kapasitas (635 pada -mtu 932) dan biaya maksimum satu segmen =
     * MTU + 2 (prefix framing). Dengan - 2, biaya tepat sama dengan
     * anggaran (selisih 0): perubahan apa pun pada encoder yang
     * menambah 1 byte akan menjatuhkan TXT ke deadlock stash yang
     * sama seperti mode lain. Margin 2 byte ini menjaga TXT tetap
     * aman dari deadlock itu. */
    case DNSTT_MODE_TXT: { int c = dnstt_server_mode_capacity(DNSTT_MODE_TXT, max_udp); return c > 4 ? c - 4 : 80; }
    /* SPF: format RDATA sama persis TXT (character-string), jadi
     * kapasitas + margin MTU-nya juga sama persis TXT. */
    case DNSTT_MODE_SPF: { int c = dnstt_server_mode_capacity(DNSTT_MODE_SPF, max_udp); return c > 4 ? c - 4 : 80; }
    case DNSTT_MODE_ATXT: { int c = dnstt_server_mode_capacity(DNSTT_MODE_ATXT, max_udp); return c > 4 ? c - 4 : 80; }  /* = TXT (932) */
    case DNSTT_MODE_NS: return 936;
    case DNSTT_MODE_MD: return 409;
    case DNSTT_MODE_MF: return requester_payload < 1232 ? 387 : 912;  /* Compact vs Standard */
    case DNSTT_MODE_CNAME: return 928;
    case DNSTT_MODE_SOA: return 928;
    case DNSTT_MODE_A:
    case DNSTT_MODE_NULL:
    case DNSTT_MODE_AAAA:
    case DNSTT_MODE_DNSKEY:
    case DNSTT_MODE_SVCB:
    case DNSTT_MODE_HTTPS:
    /* Mode generik baru (v2): MTU mengikuti kapasitas response, sama
     * seperti mode Tahap 9 di atas. */
    case DNSTT_MODE_MG:
    case DNSTT_MODE_MR:
    case DNSTT_MODE_WKS:
    case DNSTT_MODE_PTR:
    case DNSTT_MODE_HINFO:
    case DNSTT_MODE_MINFO:
    case DNSTT_MODE_MX:
    case DNSTT_MODE_RP:
    case DNSTT_MODE_RT:
    case DNSTT_MODE_SIG:
    case DNSTT_MODE_KEY:
    case DNSTT_MODE_PX:
    case DNSTT_MODE_NXT:
    case DNSTT_MODE_SRV:
    case DNSTT_MODE_ATMA:
    case DNSTT_MODE_NAPTR:
    case DNSTT_MODE_KX:
    case DNSTT_MODE_CERT:
    case DNSTT_MODE_A6:
    case DNSTT_MODE_DNAME:
    case DNSTT_MODE_SINK:
    case DNSTT_MODE_APL:
    case DNSTT_MODE_DS:
    case DNSTT_MODE_SSHFP:
    case DNSTT_MODE_IPSECKEY:
    case DNSTT_MODE_RRSIG:
    case DNSTT_MODE_NSEC:
    case DNSTT_MODE_DHCID:
    case DNSTT_MODE_NSEC3:
    case DNSTT_MODE_NSEC3PARAM:
    case DNSTT_MODE_TLSA:
    case DNSTT_MODE_SMIMEA:
    case DNSTT_MODE_HIP:
    case DNSTT_MODE_NINFO:
    case DNSTT_MODE_CDS:
    case DNSTT_MODE_OPENPGPKEY:
    case DNSTT_MODE_TKEY:
    case DNSTT_MODE_URI:
    case DNSTT_MODE_CAA: {
        /* Mode A: angka 932 dari log HC berlaku untuk encoding mentah
         * lama (4 byte data/record); encoding chunked Tahap 9 membawa
         * 3 byte/record, jadi kapasitasnya lebih kecil dan MTU harus
         * mengikuti kapasitas. Mode baru: tidak ada angka log HC.
         * Batas response mode-mode ini = EDNS requester (bukan -mtu
         * server), jadi kapasitas dihitung dari requester_payload.
         * Batas akhir tetap ditegakkan di server_input lewat kapasitas
         * query pertama. */
        int lim = requester_payload < 4096 ? requester_payload : 4096;
        int c = dnstt_server_mode_capacity(mode, lim);
        return c > 2 ? c - 2 : 80;
    }
    default: return 932;
    }
}

int dnstt_extract_txt_payload(const uint8_t *wire, size_t len, const char *domain,
                              uint8_t *out, size_t out_cap) {
    (void)domain; /* validasi suffix domain: tahap berikutnya, struktur dulu */
    if (len < 12) return -1;
    if (!(wire[2] & 0x80)) return 0;           /* QR harus 1 */
    if ((wire[3] & 0x0F) != 0) return 0;       /* RCODE harus 0 */
    int qd = (wire[4] << 8) | wire[5];
    int an = (wire[6] << 8) | wire[7];
    if (an != 1) return 0;
    size_t o = 12;
    for (int i = 0; i < qd; i++) { if (skip_name(wire, len, &o) < 0 || o + 4 > len) return -1; o += 4; }
    if (skip_name(wire, len, &o) < 0 || o + 10 > len) return -1;
    int type = (wire[o] << 8) | wire[o+1]; o += 8;
    int rdlen = (wire[o] << 8) | wire[o+1]; o += 2;
    if (type != 16) return 0;                  /* bukan TXT */
    if (o + (size_t)rdlen > len) return -1;
    /* RDATA TXT = rangkaian <len byte><string>; gabungkan semua string. */
    size_t end = o + (size_t)rdlen, total = 0;
    while (o < end) {
        uint8_t l = wire[o++];
        if (o + l > end || total + l > out_cap) return -1;
        memcpy(out + total, wire + o, l); total += l; o += l;
    }
    return (int)total;
}
