/* Unit test Noise: turunkan pubkey dari privkey, bandingkan dengan
 * pasangan kunci yang dibuat DNSTT Go (flynn/noise GenerateKeypair). */
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include "../src/dnstt_noise.h"
static int hexval(char c) { return c <= '9' ? c - '0' : c <= 'f' ? c - 'a' + 10 : c - 'A' + 10; }
static void unhex(const char *s, uint8_t *out, size_t n) { for (size_t i = 0; i < n; i++) out[i] = (uint8_t)(hexval(s[2*i]) * 16 + hexval(s[2*i+1])); }
int main(void) {
    uint8_t priv[32], pub[32], expect[32];
    unhex("9ef2d8d8a76a79f4c13cd8600ebfe91f9c351daa79363743d3407c2237011262", priv, 32);
    unhex("cbcbc8f6d4ee9fea3dd855bfde0baa99d882ae246249fe27d727cbe581c55534", expect, 32);
    if (dnstt_noise_pubkey_from_privkey(priv, pub) != 0) { printf("GAGAL derive\n"); return 1; }
    if (memcmp(pub, expect, 32) != 0) { printf("GAGAL: pubkey C != pubkey Go\n"); return 1; }
    printf("noise unit: OK (pubkey turunan C == kunci Go DNSTT)\n");
    return 0;
}
