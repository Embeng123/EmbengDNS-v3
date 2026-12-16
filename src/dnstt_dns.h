#pragma once
#include <stddef.h>
#include <stdint.h>
/* Lapisan DNS DNSTT (mode TXT), porting dari dnstt-client/dns.go (Go). */
#define DNSTT_MAX_PACKET 223   /* panjang paket KCP per query harus < 224 */
#define DNSTT_QNAME_MAX  512

/* ===== EDNS (kecepatan v1, 2026-12-10) =====
 * Ukuran payload UDP yang diiklankan client di OPT query (dan yang
 * dipakai server sebagai batas response). Dulu 1400 (ala Tomato
 * Tunnel); 4096 memberi data ~3-4x lipat per response (~3500-4000
 * byte untuk TXT, dari ~1100). Fallback otomatis ke 1400 bila 4096
 * tidak dijawab (lihat dnstt_session.c). */
#define DNSTT_EDNS_DEFAULT  4096 /* iklan default client */
#define DNSTT_EDNS_FALLBACK 1400 /* fallback bila 4096 tidak dijawab */
#define DNSTT_EDNS_MAX      4096
#define DNSTT_EDNS_MIN      512
/* Jepit ukuran EDNS ke [512, 4096]. */
static inline int dnstt_edns_clamp(int n) {
    if (n < DNSTT_EDNS_MIN) return DNSTT_EDNS_MIN;
    if (n > DNSTT_EDNS_MAX) return DNSTT_EDNS_MAX;
    return n;
}

typedef struct { uint8_t id[8]; } dnstt_client_id;

/* Bentuk nama query (tanpa wire format) untuk satu paket.
 * packet boleh NULL/0 untuk query polling kosong.
 * rng = sumber byte acak untuk padding & ClientID (injectable buat test).
 * Hasil contoh: "ingesrko....jmrxwg.t.example.com" */
int dnstt_encode_qname(const dnstt_client_id *cid, const uint8_t *packet,
                       size_t packet_len, const char *domain,
                       void (*rng)(uint8_t *buf, size_t n),
                       char *out, size_t out_cap);

/* Seperti dnstt_encode_qname, tapi beberapa paket sekaligus:
 * decoded = CID + padding + [len,paket]*. Format ini sudah dibaca
 * server sejak lama (loop unit upstream), jadi client lama/server
 * lama tetap cocok; coalescing hanya menghemat query untuk paket
 * kecil yang sudah antre. Tiap paket <=223 byte dan qname wire
 * hasil akhir wajib <=255 oktet. */
int dnstt_encode_qname_multi(const dnstt_client_id *cid,
                             const uint8_t *const *packets,
                             const size_t *packet_lens, size_t packet_count,
                             const char *domain,
                             void (*rng)(uint8_t *buf, size_t n),
                             char *out, size_t out_cap);

/* Anggaran total unit upstream sum(1+len) terbesar yang masih
 * membuat qname <=255 oktet untuk domain ini. extra_wire_octets =
 * label marker tambahan di depan domain (mis. "l0" = 3 oktet;
 * datagram "d0" juga 3). Return 0 bila domain terlalu panjang. */
size_t dnstt_qname_max_unit_bytes(const char *domain, size_t extra_wire_octets);

/* Seperti dnstt_encode_qname, tapi untuk query datagram v2: label
 * marker "d0" disisipkan sebagai label data TERAKHIR sebelum domain
 * ("<base32>.d0.<domain>"). '0' tidak ada di alfabet base32, jadi
 * query KCP normal tidak mungkin mengandung label ini. Batas ukuran
 * sama (DNSTT_MAX_PACKET 223). */
int dnstt_encode_qname_dgram(const dnstt_client_id *cid, const uint8_t *packet,
                             size_t packet_len, const char *domain,
                             void (*rng)(uint8_t *buf, size_t n),
                             char *out, size_t out_cap);

/* Pecah payload downstream (isi TXT RR) menjadi paket-paket.
 * Format: berulang { uint16 BE panjang, isi }. Memanggil cb per paket.
 * Mengembalikan jumlah paket utuh yang diberi makan; ekor yang tidak
 * lengkap (frame terpotong di ujung response) bukan error — berhenti
 * saja, KCP akan mengirim ulang bagian yang hilang. */
int dnstt_decode_downstream(const uint8_t *payload, size_t len,
                            void (*cb)(const uint8_t *pkt, size_t n, void *ctx),
                            void *ctx);

/* Bangun wire format query DNS lengkap (header+question+EDNS OPT)
 * untuk qname hasil dnstt_encode_qname. id = DNS transaction id. */
int dnstt_build_query_wire(uint16_t id, const char *qname,
                           uint8_t *out, size_t out_cap);

/* Ambil payload TXT dari wire format response DNS.
 * Mengembalikan panjang payload, 0 jika bukan response TXT yang valid,
 * -1 jika format rusak. */
int dnstt_extract_txt_payload(const uint8_t *wire, size_t len,
                              const char *domain,
                              uint8_t *out, size_t out_cap);

/* ===== Mode-mode modif HC (Tahap 7) + mode asli (Tahap 9) =====
 * Temuan reverse engineering (2026-12-06): nomor mode = kode QTYPE DNS.
 * Downstream server menjawab memakai record biasa, BUKAN TXT:
 *   mode 1 = A, 2 = NS, 3 = MD, 4 = MF, 5 = CNAME, 6 = SOA.
 * Upstream (nama query base32) TIDAK berubah; yang berubah hanya
 * QTYPE query dan cara membaca RDATA jawaban:
 *   - A/AAAA: potongan bernomor urut ala Tomato Tunnel — byte pertama
 *     RDATA = nomor potong, sisanya data (A: 3 byte, AAAA: 15 byte).
 *     Client menyusun ulang menurut nomor + membuang duplikat.
 *   - NULL (10) / OPENPGPKEY (61): byte mentah RDATA.
 *   - DNSKEY (48): 4 byte header diabaikan, sisanya byte mentah.
 *   - SVCB (64) / HTTPS (65): priority=1 + TargetName "." + satu
 *     SvcParam ech (key 5) berisi byte mentah; bentuk lama
 *     priority=0 + nama target base32 tetap diterima decoder.
 *   - CAA (257): flags=0 + tag "i" + value mentah. URI (256):
 *     priority/weight=0 + target mentah. Varian caa-b32/uri-b32
 *     mempertahankan bentuk lama yang sah RFC (tag "issue" +
 *     value base32 / target https://x/<base32>) untuk resolver
 *     yang hanya meloloskan bentuk sah itu; decoder menerima
 *     kedua bentuk di kedua varian.
 *   - NS/MD/MF/CNAME: data base32 di label-label hostname RDATA.
 *   - SOA: data base32 di MNAME + RNAME.
 * Framing: DNSTT ori membungkus downstream sebagai {uint16 len, paket}*.
 * Clue terverifikasi untuk NS: prefix itu DIBUANG (stream mentah).
 * Untuk mode lain framing diasumsikan tetap ada SETELAH decode
 * (untuk A/AAAA: setelah potongan disusun ulang) — tebakan terbaik
 * saat ini, mudah diganti di dnstt_mode_framed() bila capture live
 * membuktikan lain. */
typedef enum {
    DNSTT_MODE_TXT = 0,
    DNSTT_MODE_A = 1,
    DNSTT_MODE_NS = 2,
    DNSTT_MODE_MD = 3,
    DNSTT_MODE_MF = 4,
    DNSTT_MODE_CNAME = 5,
    DNSTT_MODE_SOA = 6,
    /* Mode "atxt" (clue teman Telegram user, 2026-12-06): trik header XL.
     * Di jalur opok XL, DNS operator hanya mengizinkan QTYPE A/AAAA dan
     * tampaknya cuma mengecek type di header — isi balasan diabaikan.
     * Jadi: query dikirim dengan QTYPE=AAAA (28), tapi upstream (base32
     * di QNAME) dan downstream (record TXT, framing uint16) PERSIS mode
     * txt. Bukan decoder per-type seperti mode 1-6.
     * TERBUKTI GAGAL di XL (8 Des 2026, 6 sesi timeout): resolver XL
     * membuang balasan yang tipenya tidak cocok dengan query (AAAA
     * dijawab TXT). Jalan yang benar = mode A/AAAA ASLI (28): query
     * AAAA dijawab record AAAA berisi data. ATXT dipertahankan sebagai
     * opsi legacy untuk server lama yang masih memakainya; server kami
     * dalam mode auto kini menjawab QTYPE 28 dengan AAAA asli. */
    DNSTT_MODE_ATXT = 7,
    /* QTYPE 10 NULL: RDATA = byte mentah (ala VayDNS / Tomato Tunnel).
     * Ini "NULL" yang sesungguhnya — beda dengan label NULL di aplikasi
     * HC/EmbengDNS yang artinya mode 2 = QTYPE NS. */
    DNSTT_MODE_NULL = 10,
    /* QTYPE 28 AAAA ASLI (Tahap 9, ala Tomato Tunnel decodeAddrAnswers):
     * query AAAA dijawab record AAAA berisi data — potongan bernomor
     * urut, byte pertama tiap RDATA = nomor potong (0..N-1), sisanya
     * data (15 byte). Client menyusun ulang menurut nomor, membuang
     * duplikat, lalu membaca framing uint16 length + paket. Sama untuk
     * mode A (1) yang kini JUGA memakai potongan bernomor ([nomor][3
     * byte data]) — format mentah lama (4 byte data per record, tanpa
     * nomor) diganti karena resolver bisa mengacak urutan / membuang
     * duplikat dan client tidak bisa membedakannya. */
    DNSTT_MODE_AAAA = 28,
    /* QTYPE 48 DNSKEY: RDATA = flags(2) + protocol(1) + algorithm(1)
     * (keempatnya nol) + byte mentah. */
    DNSTT_MODE_DNSKEY = 48,
    /* QTYPE 64 SVCB / 65 HTTPS: RDATA = priority(2)=1 +
     * TargetName "." + SvcParam ech key 5 berisi data mentah
     * (overhead 7 byte). Decoder juga menerima bentuk lama
     * priority=0 AliasMode + nama target base32. */
    DNSTT_MODE_SVCB = 64,
    DNSTT_MODE_HTTPS = 65,
    /* Mode generik baru (v2, 2026-12-10): banyak QTYPE sekaligus atas
     * permintaan Paulina ("tambahin lagi sekalian yg banyak metodenya
     * juga"). Operator kadang hanya men-throttle tipe record tertentu
     * (AAAA lebih bagus dari TXT di by.U), jadi tipe baru bisa lolos di
     * tempat AAAA/TXT ketahan. Semua hanya MANUAL (TIDAK masuk
     * auto-trial). Nilai enum = nomor QTYPE, seperti mode lama.
     * Dua tipe dilewati:
     *   - MB (7): nomor 7 sudah dipakai mode internal ATXT.
     *   - LOC (29): RDATA tetap 16 byte tanpa ekor variabel; membawa
     *     data butuh potong 12 byte/record + bantalan — tidak sebanding.
     * Bentuk RDATA dikelompokkan (lihat dnstt_rshape): resolver
     * operator umumnya hanya meneruskan byte RDATA tanpa memvalidasi
     * struktur internal record, jadi header nol + data mentah cukup
     * untuk transport; nama data memakai pola base32 yang sama dengan
     * mode NS/CNAME/SVCB. */
    DNSTT_MODE_MG = 8,
    DNSTT_MODE_MR = 9,
    DNSTT_MODE_WKS = 11,
    DNSTT_MODE_PTR = 12,
    DNSTT_MODE_HINFO = 13,
    DNSTT_MODE_MINFO = 14,
    DNSTT_MODE_MX = 15,
    DNSTT_MODE_RP = 17,
    DNSTT_MODE_RT = 21,
    DNSTT_MODE_SIG = 24,
    DNSTT_MODE_KEY = 25,
    DNSTT_MODE_PX = 26,
    DNSTT_MODE_NXT = 30,
    DNSTT_MODE_SRV = 33,
    DNSTT_MODE_ATMA = 34,
    DNSTT_MODE_NAPTR = 35,
    DNSTT_MODE_KX = 36,
    DNSTT_MODE_CERT = 37,
    DNSTT_MODE_A6 = 38,
    DNSTT_MODE_DNAME = 39,
    DNSTT_MODE_SINK = 40,
    DNSTT_MODE_APL = 42,
    DNSTT_MODE_DS = 43,
    DNSTT_MODE_SSHFP = 44,
    DNSTT_MODE_IPSECKEY = 45,
    DNSTT_MODE_RRSIG = 46,
    DNSTT_MODE_NSEC = 47,
    DNSTT_MODE_DHCID = 49,
    DNSTT_MODE_NSEC3 = 50,
    DNSTT_MODE_NSEC3PARAM = 51,
    DNSTT_MODE_TLSA = 52,
    DNSTT_MODE_SMIMEA = 53,
    DNSTT_MODE_HIP = 55,
    DNSTT_MODE_NINFO = 56,
    DNSTT_MODE_CDS = 59,
    DNSTT_MODE_OPENPGPKEY = 61,
    DNSTT_MODE_SPF = 99,
    DNSTT_MODE_TKEY = 249,
    /* QTYPE 256 URI (RFC 7553) / 257 CAA (RFC 8659): bentuk
     * bawaan sekarang mentah (URI priority/weight 0 + target
     * mentah; CAA tag "i" + value mentah), satu RR besar.
     * Varian *_B32 di bawah mempertahankan bentuk lama yang sah
     * RFC (target https://x/<base32> / value issue
     * "<label base32>.x", dipotong per RR) untuk carrier yang
     * hanya meloloskan CAA/URI yang tampak sah. Client varian
     * lama memberi label marker "l0" sebelum domain supaya
     * server auto tahu bentuk downstream yang diminta (QTYPE
     * saja tidak bisa membedakan raw vs b32). */
    DNSTT_MODE_URI = 256,
    DNSTT_MODE_CAA = 257,
    DNSTT_MODE_AUTO = -1,  /* hanya server: mode mengikuti QTYPE query per sesi */
    DNSTT_MODE_URI_B32 = -2,
    DNSTT_MODE_CAA_B32 = -3
} dnstt_mode;

uint16_t dnstt_mode_qtype(dnstt_mode mode);   /* TXT->16, lainnya = nomor mode */
int dnstt_mode_framed(dnstt_mode mode);       /* 1 = ada prefix uint16, 0 = mentah */
/* 1 = mode memakai potongan bernomor ala Tomato (A/AAAA), 0 = lainnya. */
int dnstt_mode_chunked(dnstt_mode mode);
/* Byte data per potong mode chunked (A=3, AAAA=15), 0 bila bukan chunked. */
int dnstt_mode_chunk_data(dnstt_mode mode);
/* Bantalan nol maksimal di akhir stream oleh encoder chunked
 * (= chunk_data - 1), 0 bila bukan chunked. Dipakai server saat
 * membatasi MTU sesi supaya satu segmen KCP muat dalam satu response. */
int dnstt_mode_chunk_pad(dnstt_mode mode);
/* 1 = mode A/AAAA: query upstream harus PENDEK (MTU 80 ala Tomato
 * Tunnel — jawaban untuk query panjang hilang di DNS operator XL). */
int dnstt_mode_is_addr(dnstt_mode mode);
/* 1 = varian CAA/URI base32 lama (caa-b32/uri-b32). */
int dnstt_mode_is_legacy_text(dnstt_mode mode);
/* Nama pendek mode buat log/link ("txt", "a", "ns", "null", "aaaa",
 * "dnskey", "svcb", "https", "atxt", "uri", "caa", "uri-b32",
 * "caa-b32", "mx", ...). */
const char *dnstt_mode_name(dnstt_mode mode);
/* Petakan QTYPE query ke mode (dipakai server mode auto + trial client):
 * 16->TXT, 28->AAAA (asli), 10->NULL, 48->DNSKEY, 64->SVCB, 65->HTTPS,
 * 1..6->mode itu, plus semua QTYPE generik baru (8, 9, 11..15, 17, 21,
 * 24..26, 30, 34..40, 42..47, 49..53, 55, 56, 59, 61, 99, 249, 256, 257).
 * 0 = dikenal, -1 = QTYPE tidak didukung. */
int dnstt_mode_from_qtype(uint16_t qtype, dnstt_mode *out);
/* Parse nama mode dari CLI/link ("txt", "a", "1", "null", "10", "aaaa",
 * "28", "dnskey", "48", "svcb", "64", "https", "65", "atxt", "uri",
 * "256", "caa", "257", "uri-b32", "caa-b32", "mx", "15", ... —
 * nama atau nomor QTYPE). Nomor 256/257 selalu bentuk raw baru.
 * "auto" -> DNSTT_MODE_AUTO. 0 = dikenal, -1 = tidak dikenal. */
int dnstt_mode_parse(const char *s, dnstt_mode *out);

/* Bentuk RDATA mode generik baru (lihat komentar enum di atas).
 * DNSTT_SHAPE_NONE = bukan mode generik (mode lama / ATXT / AUTO /
 * URI / CAA yang format khususnya sah RFC, bukan tabel ini). */
typedef enum {
    DNSTT_SHAPE_NONE = 0,
    DNSTT_SHAPE_RAW,        /* RDATA = byte mentah payload */
    DNSTT_SHAPE_HDR,        /* RDATA = header tetap + byte mentah */
    DNSTT_SHAPE_NAME,       /* RDATA = satu nama berisi data base32 */
    DNSTT_SHAPE_NAME2,      /* RDATA = dua nama berisi data base32 */
    DNSTT_SHAPE_HDR_NAME,   /* RDATA = header tetap + satu nama base32 */
    DNSTT_SHAPE_HDR_NAME2,  /* RDATA = header tetap + dua nama base32 */
    DNSTT_SHAPE_TXTSTR      /* RDATA = rangkaian character-string 255
                             * byte seperti TXT (SPF type 99, RFC 4408:
                             * format RDATA SPF memang sama dengan TXT) */
} dnstt_rshape;
/* Bentuk RDATA + header tetap mode generik baru. hdr diisi template
 * header nol (buffer minimal 18 byte). 0 = mode generik (shape +
 * hdr terisi), -1 = bukan mode generik (termasuk URI/CAA). */
int dnstt_mode_rshape(dnstt_mode mode, dnstt_rshape *shape, uint8_t *hdr, size_t *hdr_len);

/* Bangun query wire dengan QTYPE + ukuran EDNS tertentu (512..4096,
 * dijepit otomatis). Dipakai sesi v1-speed: default 4096, fallback 1400. */
int dnstt_build_query_wire_typed_edns(uint16_t id, const char *qname, uint16_t qtype,
                                      int edns_size, uint8_t *out, size_t out_cap);

/* Bangun query wire dengan QTYPE tertentu (versi umum dari yang di atas).
 * Ukuran EDNS = fallback (1400); sesi pakai varian _edns di atas. */
int dnstt_build_query_wire_typed(uint16_t id, const char *qname, uint16_t qtype,
                                 uint8_t *out, size_t out_cap);

/* Ekstrak byte stream downstream dari response sesuai mode: menggabung
 * semua RR jawaban yang tipenya cocok. Hasilnya stream SEBELUM deframing
 * (lihat dnstt_decode_downstream_mode). 0 = tidak ada data, -1 = rusak. */
int dnstt_extract_downstream(const uint8_t *wire, size_t len,
                             const char *domain, dnstt_mode mode,
                             uint8_t *out, size_t out_cap);

/* Pecah stream downstream menjadi paket sesuai aturan framing mode. */
int dnstt_decode_downstream_mode(const uint8_t *payload, size_t len, dnstt_mode mode,
                                 void (*cb)(const uint8_t *pkt, size_t n, void *ctx),
                                 void *ctx);

/* ===== Sisi server (Tahap 8: embengdns-server) =====
 * Porting dnstt-server Go (responseFor/recvLoop/sendLoop) + encoder
 * downstream mode 1-6 yang merupakan cerminan decoder client Tahap 7. */

/* Hasil parse satu query mentah untuk server. */
typedef struct {
    uint16_t id;
    uint16_t flags;          /* flags mentah query */
    uint16_t qtype, qclass;
    int has_opt;             /* query membawa EDNS OPT */
    int requester_payload;   /* ukuran payload UDP requester (EDNS), min 512 */
    int rcode;               /* 0 = layak data; selain itu = kode error balasan */
    int badvers;             /* rcode adalah BADVERS (extended, lewat OPT TTL) */
    int is_ours;             /* qname berakhiran domain kita */
    int is_dgram;            /* query datagram v2: label marker "d0" */
    int legacy_text;         /* client minta CAA/URI base32 lama: label "l0" */
    uint8_t question[DNSTT_QNAME_MAX + 8]; /* wire question (nama + type/class) */
    size_t question_len;
    size_t qname_wire_len;   /* panjang nama saja di dalam question */
    size_t domain_wire_off;  /* offset suffix domain di dalam nama question */
    uint8_t payload[1024];   /* payload upstream terdekode (base32 qname) */
    size_t payload_len;
} dnstt_query_info;

/* Parse query untuk server domain `domain`. max_udp = batas payload UDP
 * server (flag -mtu, default 1232 persis Go). want_qtype: QTYPE yang
 * diterima (0 = mode auto: salah satu 16/28/1/2/3/4/5/6); QTYPE lain ->
 * NXDOMAIN persis Go. Mengembalikan 0 bila wire terparse (qi.rcode
 * menjelaskan kelayakan), -1 bila wire rusak total (tidak usah dibalas),
 * -2 bila QR=1 (bukan query; abaikan). */
int dnstt_server_parse_query(const uint8_t *wire, size_t len, const char *domain,
                             int max_udp, uint16_t want_qtype, dnstt_query_info *qi);

/* Bangun response data (RCODE 0) untuk query: header QR+AA, question
 * digema, OPT bila query punya, satu/lebih RR jawaban bertipe mode dengan
 * TTL 60 berisi payload downstream (stream framed / mentah utk NS).
 * Mengembalikan panjang wire, -1 bila tak muat. */
int dnstt_server_build_response(const dnstt_query_info *qi, dnstt_mode mode,
                                const uint8_t *payload, size_t plen,
                                uint8_t *out, size_t out_cap);

/* Bangun response error sederhana (NXDOMAIN/FORMERR/NOTIMPL/BADVERS). */
int dnstt_server_build_error(const dnstt_query_info *qi, uint8_t *out, size_t out_cap);

/* Anggaran byte stream downstream yang muat dalam satu response mode
 * `mode` pada batas wire `limit`, dengan nama question terburuk
 * (255 oktet) — padanan computeMaxEncodedPayload Go untuk TXT dan
 * geometri RR masing-masing mode untuk 1-6. */
int dnstt_server_mode_capacity(dnstt_mode mode, int limit);

/* Kapasitas qname-aware: sama seperti di atas tapi question aktual
 * query ini (poll kosong qname 48 oktet vs batch penuh 255): budget
 * naik ~20% di poll/ACK mode by.U @1232 (NAPTR 562->675, 4->5 paket
 * ENet/respons) tanpa menaikkan wire maks. MTU sesi/fragmen tetap
 * worst-case (paket dibuat sebelum tahu query penjemputnya). */
int dnstt_server_mode_capacity_qi(dnstt_mode mode, int limit,
                                  const dnstt_query_info *qi);

/* MTU KCP sesi server per mode: TXT = capacity(1232)-2 ala Go;
 * mode 1-6 mengikuti angka log server HC (932/936/409/912/928/928);
 * mode 4 compact (387) dipilih bila requester_payload < 1232. */
int dnstt_server_mode_mtu(dnstt_mode mode, int max_udp, int requester_payload);
