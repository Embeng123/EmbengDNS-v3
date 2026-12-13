#include "dnstt_noise.h"
#include "dnstt_dgram.h"
#include <stdlib.h>
#include <string.h>
#include <noise/protocol.h>
#define DNSTT_NOISE_PROLOGUE "dnstt 2020-04-13"
#define DNSTT_NOISE_MAXMSG 65535
#define DNSTT_NOISE_CHUNK 4096
struct dnstt_noise {
    dnstt_io io;
    NoiseCipherState *send_cs;
    NoiseCipherState *recv_cs;
    uint8_t plain[DNSTT_NOISE_MAXMSG];
    size_t plain_len, plain_off;
    uint8_t dgram_key[32]; /* kunci jalur datagram v2 (HKDF dari handshake hash) */
    int dgram_ready;       /* 1 bila dgram_key valid */
};
/* Ambil handshake hash sesudah SPLIT lalu turunkan kunci datagram.
 * Dipanggil di kedua sisi (client + server) sebelum hs dibebaskan. */
static void noise_derive_dgram_key_at_split(dnstt_noise *n, NoiseHandshakeState *hs) {
    uint8_t hh[32];
    int ok = 0;
    if (noise_handshakestate_get_handshake_hash(hs, hh, sizeof hh) == NOISE_ERROR_NONE) {
        dnstt_dgram_derive_key(hh, n->dgram_key);
        /* KDF di atas void: kegagalan internalnya hanya terlihat
         * sebagai kunci nol — anggap itu gagal (fail-closed). */
        static const uint8_t zero[32] = {0};
        ok = memcmp(n->dgram_key, zero, 32) != 0;
    }
    memset(hh, 0, sizeof hh);
    n->dgram_ready = ok;
    if (!ok) memset(n->dgram_key, 0, sizeof n->dgram_key);
}
static int send_frame(dnstt_noise *n, const uint8_t *buf, size_t len) {
    uint8_t hdr[2] = { (uint8_t)(len >> 8), (uint8_t)len };
    if (n->io.write_all(n->io.ctx, hdr, 2) != 0) return -1;
    return n->io.write_all(n->io.ctx, buf, len);
}
static int recv_frame(dnstt_noise *n, uint8_t *buf, size_t *len_out) {
    uint8_t hdr[2];
    if (n->io.read_exact(n->io.ctx, hdr, 2) != 0) return -1;
    size_t len = ((size_t)hdr[0] << 8) | hdr[1];
    if (n->io.read_exact(n->io.ctx, buf, len) != 0) return -1;
    *len_out = len;
    return 0;
}
dnstt_noise *dnstt_noise_client_new(const dnstt_io *io, const uint8_t server_pubkey[32]) {
    dnstt_noise *n = calloc(1, sizeof *n);
    if (!n) return NULL;
    n->io = *io;
    NoiseHandshakeState *hs = NULL;
    NoiseBuffer mbuf; uint8_t msg[DNSTT_NOISE_MAXMSG];
    if (noise_handshakestate_new_by_name(&hs, "Noise_NK_25519_ChaChaPoly_BLAKE2s", NOISE_ROLE_INITIATOR) != NOISE_ERROR_NONE) goto fail;
    if (noise_handshakestate_set_prologue(hs, DNSTT_NOISE_PROLOGUE, strlen(DNSTT_NOISE_PROLOGUE)) != NOISE_ERROR_NONE) goto fail;
    {
        NoiseDHState *dh = noise_handshakestate_get_remote_public_key_dh(hs);
        if (!dh || noise_dhstate_set_public_key(dh, server_pubkey, 32) != NOISE_ERROR_NONE) goto fail;
    }
    if (noise_handshakestate_start(hs) != NOISE_ERROR_NONE) goto fail;
    for (;;) {
        int action = noise_handshakestate_get_action(hs);
        if (action == NOISE_ACTION_WRITE_MESSAGE) {
            noise_buffer_set_output(mbuf, msg, sizeof msg);
            if (noise_handshakestate_write_message(hs, &mbuf, NULL) != NOISE_ERROR_NONE) goto fail;
            if (send_frame(n, msg, mbuf.size) != 0) goto fail;
        } else if (action == NOISE_ACTION_READ_MESSAGE) {
            size_t len;
            if (recv_frame(n, msg, &len) != 0) goto fail;
            noise_buffer_set_input(mbuf, msg, len);
            if (noise_handshakestate_read_message(hs, &mbuf, NULL) != NOISE_ERROR_NONE) goto fail;
        } else if (action == NOISE_ACTION_SPLIT) {
            if (noise_handshakestate_split(hs, &n->send_cs, &n->recv_cs) != NOISE_ERROR_NONE) goto fail;
            noise_derive_dgram_key_at_split(n, hs);
            noise_handshakestate_free(hs);
            return n;
        } else goto fail;
    }
fail:
    if (hs) noise_handshakestate_free(hs);
    free(n);
    return NULL;
}
dnstt_noise *dnstt_noise_server_new(const dnstt_io *io, const uint8_t privkey[32]) {
    dnstt_noise *n = calloc(1, sizeof *n);
    if (!n) return NULL;
    n->io = *io;
    NoiseHandshakeState *hs = NULL;
    NoiseBuffer mbuf, pbuf; uint8_t msg[DNSTT_NOISE_MAXMSG]; uint8_t payload[DNSTT_NOISE_MAXMSG];
    if (noise_handshakestate_new_by_name(&hs, "Noise_NK_25519_ChaChaPoly_BLAKE2s", NOISE_ROLE_RESPONDER) != NOISE_ERROR_NONE) goto fail;
    if (noise_handshakestate_set_prologue(hs, DNSTT_NOISE_PROLOGUE, strlen(DNSTT_NOISE_PROLOGUE)) != NOISE_ERROR_NONE) goto fail;
    {
        NoiseDHState *dh = noise_handshakestate_get_local_keypair_dh(hs);
        if (!dh || noise_dhstate_set_keypair_private(dh, privkey, 32) != NOISE_ERROR_NONE) goto fail;
    }
    if (noise_handshakestate_start(hs) != NOISE_ERROR_NONE) goto fail;
    for (;;) {
        int action = noise_handshakestate_get_action(hs);
        if (action == NOISE_ACTION_READ_MESSAGE) {
            size_t len;
            if (recv_frame(n, msg, &len) != 0) goto fail;
            noise_buffer_set_input(mbuf, msg, len);
            noise_buffer_set_output(pbuf, payload, sizeof payload);
            /* payload client dibaca ke buffer lalu diabaikan */
            if (noise_handshakestate_read_message(hs, &mbuf, &pbuf) != NOISE_ERROR_NONE) goto fail;
        } else if (action == NOISE_ACTION_WRITE_MESSAGE) {
            noise_buffer_set_output(mbuf, msg, sizeof msg);
            if (noise_handshakestate_write_message(hs, &mbuf, NULL) != NOISE_ERROR_NONE) goto fail;
            if (send_frame(n, msg, mbuf.size) != 0) goto fail;
        } else if (action == NOISE_ACTION_SPLIT) {
            if (noise_handshakestate_split(hs, &n->send_cs, &n->recv_cs) != NOISE_ERROR_NONE) goto fail;
            noise_derive_dgram_key_at_split(n, hs);
            noise_handshakestate_free(hs);
            return n;
        } else goto fail;
    }
fail:
    if (hs) noise_handshakestate_free(hs);
    free(n);
    return NULL;
}
int dnstt_noise_dgram_key(dnstt_noise *n, uint8_t out32[32]) {
    if (!n || !out32 || !n->dgram_ready) return -1;
    memcpy(out32, n->dgram_key, 32);
    return 0;
}
int dnstt_noise_gen_keypair(uint8_t privkey_out[32], uint8_t pubkey_out[32]) {
    NoiseDHState *dh = NULL;
    if (noise_dhstate_new_by_name(&dh, "25519") != NOISE_ERROR_NONE) return -1;
    int rc = -1;
    if (noise_dhstate_generate_keypair(dh) == NOISE_ERROR_NONE &&
        noise_dhstate_get_keypair(dh, privkey_out, 32, pubkey_out, 32) == NOISE_ERROR_NONE)
        rc = 0;
    noise_dhstate_free(dh);
    return rc;
}
int dnstt_noise_write(dnstt_noise *n, const uint8_t *buf, size_t len) {
    /* JANGAN static: buffer bersama = data race antar sesi di server
     * (banyak dnstt_noise menulis bersamaan) -> ciphertext rusak. */
    uint8_t enc[DNSTT_NOISE_CHUNK + 16];
    while (len > 0) {
        size_t chunk = len > DNSTT_NOISE_CHUNK ? DNSTT_NOISE_CHUNK : len;
        memcpy(enc, buf, chunk);
        NoiseBuffer b; noise_buffer_set_inout(b, enc, chunk, sizeof enc);
        if (noise_cipherstate_encrypt(n->send_cs, &b) != NOISE_ERROR_NONE) return -1;
        if (send_frame(n, enc, b.size) != 0) return -1;
        buf += chunk; len -= chunk;
    }
    return 0;
}
int dnstt_noise_read(dnstt_noise *n, uint8_t *buf, size_t len) {
    uint8_t enc[DNSTT_NOISE_MAXMSG];   /* lokal, bukan static: alasan sama seperti write */
    while (len > 0) {
        if (n->plain_off >= n->plain_len) {
            size_t elen;
            if (recv_frame(n, enc, &elen) != 0) return -1;
            NoiseBuffer b; noise_buffer_set_inout(b, enc, elen, sizeof enc);
            if (noise_cipherstate_decrypt(n->recv_cs, &b) != NOISE_ERROR_NONE) return -1;
            memcpy(n->plain, enc, b.size);
            n->plain_len = b.size; n->plain_off = 0;
            if (b.size == 0) continue;
        }
        size_t avail = n->plain_len - n->plain_off;
        size_t take = avail < len ? avail : len;
        memcpy(buf, n->plain + n->plain_off, take);
        n->plain_off += take; buf += take; len -= take;
    }
    return 0;
}
void dnstt_noise_free(dnstt_noise *n) {
    if (!n) return;
    if (n->send_cs) noise_cipherstate_free(n->send_cs);
    if (n->recv_cs) noise_cipherstate_free(n->recv_cs);
    free(n);
}
int dnstt_noise_pubkey_from_privkey(const uint8_t privkey[32], uint8_t pubkey_out[32]) {
    NoiseDHState *dh = NULL;
    if (noise_dhstate_new_by_name(&dh, "25519") != NOISE_ERROR_NONE) return -1;
    int rc = -1;
    if (noise_dhstate_set_keypair_private(dh, privkey, 32) == NOISE_ERROR_NONE) {
        if (noise_dhstate_get_public_key(dh, pubkey_out, 32) == NOISE_ERROR_NONE) rc = 0;
    }
    noise_dhstate_free(dh);
    return rc;
}
