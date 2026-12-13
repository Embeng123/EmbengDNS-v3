#include "base32.h"
static const char ENC[] = "abcdefghijklmnopqrstuvwxyz234567";
int base32_encode(const uint8_t *in, size_t in_len, char *out, size_t out_cap) {
    size_t o = 0; uint32_t acc = 0; int bits = 0;
    for (size_t i = 0; i < in_len; i++) {
        acc = (acc << 8) | in[i]; bits += 8;
        while (bits >= 5) {
            if (o + 1 >= out_cap) return -1;
            out[o++] = ENC[(acc >> (bits - 5)) & 31];
            bits -= 5;
        }
    }
    if (bits > 0) { if (o + 1 >= out_cap) return -1; out[o++] = ENC[(acc << (5 - bits)) & 31]; }
    if (o >= out_cap) return -1; out[o] = 0; return (int)o;
}
int base32_decode(const char *in, size_t in_len, uint8_t *out, size_t out_cap) {
    size_t o = 0; uint32_t acc = 0; int bits = 0;
    for (size_t i = 0; i < in_len; i++) {
        char c = in[i]; int v;
        if (c >= 'a' && c <= 'z') v = c - 'a';
        else if (c >= 'A' && c <= 'Z') v = c - 'A';
        else if (c >= '2' && c <= '7') v = c - '2' + 26;
        else if (c == '=') break;
        else return -1;
        acc = (acc << 5) | (uint32_t)v; bits += 5;
        if (bits >= 8) { if (o >= out_cap) return -1; out[o++] = (uint8_t)(acc >> (bits - 8)); bits -= 8; }
    }
    return (int)o;
}
