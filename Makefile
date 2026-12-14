CC ?= gcc
CFLAGS ?= -O2 -Wall -Wextra -std=c11
# Android: pthread menyatu di libc (bionic) — tidak ada -lpthread terpisah.
# Target android-* menimpa ini jadi kosong; Linux tetap -lpthread.
LDLIBS ?= -lpthread
NC = third_party/noise-c
GOLD = $(NC)/src/crypto/goldilocks/src
GOLD_ARCH ?= arch_ref64
NCFLAGS = -O2 -std=c99 -w -I$(NC)/include -I$(NC)/src -I$(NC)/src/protocol -I$(GOLD)/include -I$(GOLD)/p448 -I$(GOLD)/p448/$(GOLD_ARCH) -DED25519_CUSTOMHASH -DED25519_CUSTOMRANDOM
NOISE_SRCS = \
	$(NC)/src/protocol/cipherstate.c $(NC)/src/protocol/dhstate.c $(NC)/src/protocol/errors.c \
	$(NC)/src/protocol/handshakestate.c $(NC)/src/protocol/hashstate.c $(NC)/src/protocol/internal.c \
	$(NC)/src/protocol/names.c $(NC)/src/protocol/patterns.c $(NC)/src/protocol/randstate.c \
	$(NC)/src/protocol/signstate.c $(NC)/src/protocol/symmetricstate.c $(NC)/src/protocol/util.c \
	$(NC)/src/protocol/rand_os.c \
	$(NC)/src/backend/ref/dh-curve448.c $(NC)/src/backend/ref/dh-newhope.c $(NC)/src/backend/ref/hash-blake2s.c \
	$(NC)/src/backend/ref/cipher-aesgcm.c $(NC)/src/backend/ref/cipher-chachapoly.c $(NC)/src/backend/ref/dh-curve25519.c \
	$(NC)/src/backend/ref/hash-blake2b.c $(NC)/src/backend/ref/hash-sha256.c $(NC)/src/backend/ref/hash-sha512.c \
	$(NC)/src/backend/ref/sign-ed25519.c \
	$(NC)/src/crypto/blake2/blake2s.c $(NC)/src/crypto/blake2/blake2b.c \
	$(NC)/src/crypto/curve448/curve448.c $(GOLD)/p448/$(GOLD_ARCH)/p448.c \
	$(NC)/src/crypto/newhope/batcher.c $(NC)/src/crypto/newhope/error_correction.c $(NC)/src/crypto/newhope/fips202.c \
	$(NC)/src/crypto/newhope/newhope.c $(NC)/src/crypto/newhope/ntt.c $(NC)/src/crypto/newhope/poly.c \
	$(NC)/src/crypto/newhope/precomp.c $(NC)/src/crypto/newhope/reduce.c $(NC)/src/crypto/newhope/crypto_stream_chacha20.c \
	$(NC)/src/crypto/aes/rijndael-alg-fst.c $(NC)/src/crypto/chacha/chacha.c $(NC)/src/crypto/donna/poly1305-donna.c \
	$(NC)/src/crypto/ghash/ghash.c $(NC)/src/crypto/sha2/sha256.c $(NC)/src/crypto/sha2/sha512.c \
	$(NC)/src/crypto/ed25519/ed25519.c
SRC = src/base32.c src/dnstt_dns.c src/dnstt_dgram.c src/dgram_udp_io.c src/dnstt_kcp.c src/dnstt_kcp_stream.c src/dnstt_noise.c src/dnstt_smux.c src/dnstt_session.c src/dnstt_tunnels.c src/dnstt_udp_relay.c src/pacer.c third_party/kcp/ikcp.c
CLIENT_SRC = $(SRC) src/dnstt_decoy.c
INC = -Isrc -Ithird_party/kcp -I$(NC)/include
all: embengdns
libnoise.a: $(NOISE_SRCS)
	@rm -rf /tmp/embeng-noise-obj
	@mkdir -p /tmp/embeng-noise-obj
	@for f in $(NOISE_SRCS); do \
		o=/tmp/embeng-noise-obj/$$(echo $$f | sed 's|/|_|g; s|\.c$$|.o|'); \
		$(CC) $(NCFLAGS) -c $$f -o $$o || exit 1; \
	done
	ar rcs $@ /tmp/embeng-noise-obj/*.o
embengdns: $(CLIENT_SRC) src/main.c libnoise.a
	$(CC) $(CFLAGS) $(INC) -o $@ $(CLIENT_SRC) src/main.c libnoise.a $(LDLIBS) -Wl,-s
# Tahap 8: server DNSTT dalam C (pengganti binary server Go/HC di VPS)
SRV_SRC = $(SRC) src/dnstt_server.c src/dnstt_socks5.c
# Binary server SAJA (audit 2026-12-12): mesin client (dnstt_session.c
# 68KB + dnstt_tunnels.c + dgram_udp_io.c yang bergantung ke sesi
# client) TIDAK ikut binary server — server tidak pernah memanggilnya.
# SRV_SRC utuh tetap dipakai tes (tes e2e menjalankan client asli
# melawan server dalam satu proses). --gc-sections membuang fungsi
# tak terpakai lain dari modul bersama. Watermark Embeng di
# server_main.c tetap tertanam (string yang dirujuk kode hidup).
SRV_BIN_SRC = $(filter-out src/dnstt_session.c src/dnstt_tunnels.c src/dgram_udp_io.c,$(SRC)) src/dnstt_server.c src/dnstt_socks5.c
embengdns-server: $(SRV_BIN_SRC) src/server_main.c libnoise.a FORCE
	$(CC) $(CFLAGS) -ffunction-sections -fdata-sections $(INC) -o $@ $(SRV_BIN_SRC) src/server_main.c libnoise.a $(LDLIBS) -Wl,--gc-sections -Wl,-s
FORCE:
# FORCE di atas: release-server menimpa CFLAGS per-target; tanpa paksa
# rebuild, make menganggap binary lama sudah mutakhir dan hanya
# men-strip ulang binary non-release.
release-server: CFLAGS = -O3 -flto -Wall -Wextra -std=c11 -fvisibility=hidden -DNDEBUG
release-server: embengdns-server
	strip -s embengdns-server
# Rilis closed-source: optimasi penuh + strip (simbol dibuang, susah dibongkar)
release: CFLAGS = -O3 -flto -Wall -Wextra -std=c11 -fvisibility=hidden -DNDEBUG
release: clean embengdns
	strip -s embengdns
	cp embengdns libembengdns.so
test: $(SRC) src/dnstt_decoy.c tests/test_main.c tests/test_kcp.c tests/test_decoy.c libnoise.a
	$(CC) $(CFLAGS) $(INC) -o /tmp/test_decoy src/base32.c src/dnstt_dns.c src/dnstt_decoy.c tests/test_decoy.c -lpthread && /tmp/test_decoy
	$(CC) $(CFLAGS) $(INC) -o /tmp/test_slowdns_c src/base32.c src/dnstt_dns.c tests/test_main.c && /tmp/test_slowdns_c
	$(CC) $(CFLAGS) $(INC) -o /tmp/test_kcp $(SRC) tests/test_kcp.c libnoise.a -lpthread && /tmp/test_kcp
	$(CC) $(CFLAGS) $(INC) -o /tmp/test_kcp_wrapper $(SRC) tests/test_kcp_wrapper.c libnoise.a -lpthread && /tmp/test_kcp_wrapper
	$(CC) $(CFLAGS) $(INC) -o /tmp/test_noise_unit src/dnstt_noise.c src/dnstt_dgram.c src/dnstt_dns.c src/base32.c tests/test_noise_unit.c libnoise.a && /tmp/test_noise_unit
	$(CC) $(CFLAGS) $(INC) -o /tmp/test_smux_unit src/dnstt_smux.c tests/test_smux_interop.c -lpthread && echo "(test smux interop penuh: make test-smux-interop, butuh server Go jalan)"
	$(CC) $(CFLAGS) $(INC) -o /tmp/test_e2e $(SRC) tests/test_e2e.c libnoise.a -lpthread && /tmp/test_e2e
	$(CC) $(CFLAGS) $(INC) -o /tmp/test_modes src/base32.c src/dnstt_dns.c tests/test_modes.c && /tmp/test_modes
	$(CC) $(CFLAGS) $(INC) -o /tmp/test_server_dns src/base32.c src/dnstt_dns.c tests/test_server_dns.c && /tmp/test_server_dns
	$(CC) $(CFLAGS) $(INC) -o /tmp/test_server_e2e $(SRV_SRC) tests/test_server_e2e.c libnoise.a -lpthread && /tmp/test_server_e2e
	$(CC) $(CFLAGS) $(INC) -o /tmp/test_server_stress $(SRV_SRC) tests/test_server_stress.c libnoise.a -lpthread && /tmp/test_server_stress
	$(CC) $(CFLAGS) $(INC) -o /tmp/test_udp_relay $(SRV_SRC) tests/test_udp_relay.c libnoise.a -lpthread && /tmp/test_udp_relay
	$(CC) $(CFLAGS) $(INC) -o /tmp/test_smux_concurrent $(SRV_SRC) tests/test_smux_concurrent.c libnoise.a -lpthread && /tmp/test_smux_concurrent
	$(CC) $(CFLAGS) $(INC) -o /tmp/test_dgram src/dnstt_dgram.c src/dnstt_noise.c src/dnstt_dns.c src/base32.c tests/test_dgram.c libnoise.a -lpthread && /tmp/test_dgram
	$(CC) $(CFLAGS) $(INC) -o /tmp/test_socks5 src/dnstt_socks5.c tests/test_socks5.c -lpthread && /tmp/test_socks5
	$(CC) $(CFLAGS) $(INC) -o /tmp/test_dgram_server $(SRV_SRC) tests/test_dgram_server.c libnoise.a -lpthread && /tmp/test_dgram_server
	# test_dgram_client: heartbeat pompa dipercepat ke 3 detik (HANYA
	# biner tes ini) supaya bagian (wake) bisa memeriksa baris
	# "pompa datagram hidup" tanpa menunggu 60 detik; produksi tetap
	# 60 detik (default DNSTT_DGRAM_HEARTBEAT_MS di dnstt_session.c).
	# Ambang/hukuman fallback per-tujuan juga dipercepat di biner
	# tes ini saja (produksi 4 dtk / 60 dtk, lihat dnstt_session.c).
	$(CC) $(CFLAGS) $(INC) -DDNSTT_DGRAM_HEARTBEAT_MS=3000 -DDNSTT_DGRAM_COUNTER_MS=3000 -DDNSTT_DGRAM_FB_FAIL_MS=1000 -DDNSTT_DGRAM_FB_PENALTY_MS=3000 -DDNSTT_DGRAM_FB_PENALTY_MAX_MS=6000 -o /tmp/test_dgram_client $(SRV_SRC) tests/test_dgram_client.c libnoise.a -lpthread && /tmp/test_dgram_client
	$(CC) $(CFLAGS) $(INC) -o /tmp/test_dgram_wake $(SRV_SRC) tests/test_dgram_wake.c libnoise.a -lpthread && /tmp/test_dgram_wake
	$(CC) $(CFLAGS) $(INC) -o /tmp/test_dgram_starvation $(filter-out src/dnstt_session.c,$(SRC)) tests/test_dgram_starvation.c libnoise.a -lpthread && /tmp/test_dgram_starvation
# Tes interop smux lawan server Go xtaci/smux (butuh /tmp/smuxecho jalan di :25556)
test-smux-interop:
	$(CC) $(CFLAGS) $(INC) -o /tmp/test_smux_interop src/dnstt_smux.c tests/test_smux_interop.c && /tmp/test_smux_interop
# Tes interop Noise lawan server Go DNSTT ori (butuh /tmp/noiseecho jalan di :25555)
test-noise-interop: libnoise.a
	$(CC) $(CFLAGS) $(INC) -o /tmp/test_noise_interop src/dnstt_noise.c tests/test_noise_interop.c libnoise.a && /tmp/test_noise_interop
# Cross-compile Android arm64 (dipakai GitHub Actions; NDK harus terpasang).
# Hasil: android/app/src/main/jniLibs/arm64-v8a/libembengdns.so (executable PIE)
android-arm64:
	@test -n "$$ANDROID_NDK_HOME" || (echo "ANDROID_NDK_HOME belum diset" && exit 1)
	$(MAKE) clean
	$(MAKE) CC="$$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android24-clang" \
		CFLAGS="-O3 -flto -Wall -Wextra -std=c11 -fvisibility=hidden -DNDEBUG -fPIE -pie" LDLIBS= embengdns
	mkdir -p android/app/src/main/jniLibs/arm64-v8a
	cp embengdns android/app/src/main/jniLibs/arm64-v8a/libembengdns.so
	@echo "OK: android/app/src/main/jniLibs/arm64-v8a/libembengdns.so"

# Varian 32-bit untuk HP lama/murah (armeabi-v7a). Kode C kita portabel
# (noise-c pakai arch_ref64), jadi cukup ganti target clang saja.
android-armv7:
	@test -n "$$ANDROID_NDK_HOME" || (echo "ANDROID_NDK_HOME belum diset" && exit 1)
	$(MAKE) clean
	$(MAKE) CC="$$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/armv7a-linux-androideabi24-clang" \
		CFLAGS="-O3 -flto -Wall -Wextra -std=c11 -fvisibility=hidden -DNDEBUG -fPIE -pie" LDLIBS= GOLD_ARCH=arch_32 embengdns
	mkdir -p android/app/src/main/jniLibs/armeabi-v7a
	cp embengdns android/app/src/main/jniLibs/armeabi-v7a/libembengdns.so
	@echo "OK: android/app/src/main/jniLibs/armeabi-v7a/libembengdns.so"

# Dua-duanya: APK universal (semua HP ARM).
android-all: android-arm64 android-armv7
clean:
	rm -f embengdns libembengdns.so slowdns-c libnoise.a
.PHONY: all test clean release test-noise-interop test-smux-interop FORCE
