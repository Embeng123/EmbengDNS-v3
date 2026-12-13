#pragma once
#include <stddef.h>
#include <stdint.h>
/* RFC 4648 base32, no padding, lowercase output (persis dnstt-client Go). */
int base32_encode(const uint8_t *in, size_t in_len, char *out, size_t out_cap);
/* Decode lowercase/uppercase base32 without padding. Returns bytes or -1. */
int base32_decode(const char *in, size_t in_len, uint8_t *out, size_t out_cap);
