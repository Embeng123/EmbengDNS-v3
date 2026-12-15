CC ?= gcc
CFLAGS ?= -O2 -Wall -Wextra -std=c11
# Android: pthread menyatu di libc (bionic) — tidak ada -lpthread terpisah.
# Target android-* menimpa ini jadi kosong; Linux tetap -lpthread.
LDLIBS ?= -lpthread
NC = third_party/noise-c
GOLD = $(NC)/src/crypto/goldilocks/src
GOLD_ARCH ?= arch_ref64
NCFLAGS = -O2 -std=c99 -w -I$(NC)/include -I$(NC)/src -I$(NC)/src/protocol -I$(GOLD)/include -I$(GOLD)/p448 -I$(GOLD)/p448/$(GOLD_ARCH) -DED25519_CUSTOMHASH -DED25519_CUSTOMRANDOM
# Hanya cipherstate+hashstate noise-c yang dipakai PSK (ChaChaPoly +
# HKDF-BLAKE2s). Modul Noise NK (handshake/dh/sign/newhope/curve448/
# ed25519/aes/sha) dibuang 2026-12-15.
NOISE_SRCS = \
	$(NC)/src/protocol/cipherstate.c $(NC)/src/protocol/errors.c \
	$(NC)/src/protocol/hashstate.c $(NC)/src/protocol/internal.c \
	$(NC)/src/protocol/names.c $(NC)/src/protocol/patterns.c $(NC)/src/protocol/randstate.c \
	$(NC)/src/protocol/symmetricstate.c $(NC)/src/protocol/util.c \
	$(NC)/src/protocol/rand_os.c \
	$(NC)/src/backend/ref/hash-blake2s.c $(NC)/src/backend/ref/hash-blake2b.c \
	$(NC)/src/backend/ref/hash-sha256.c $(NC)/src/backend/ref/hash-sha512.c \
	$(NC)/src/backend/ref/cipher-chachapoly.c $(NC)/src/backend/ref/cipher-aesgcm.c \
	$(NC)/src/crypto/blake2/blake2s.c $(NC)/src/crypto/blake2/blake2b.c \
	$(NC)/src/crypto/chacha/chacha.c $(NC)/src/crypto/donna/poly1305-donna.c \
	$(NC)/src/crypto/aes/rijndael-alg-fst.c $(NC)/src/crypto/ghash/ghash.c \
	$(NC)/src/crypto/sha2/sha256.c $(NC)/src/crypto/sha2/sha512.c
SRC = src/base32.c src/dnstt_dns.c src/dnstt_dgram.c src/dgram_udp_io.c src/dnstt_psk.c src/dnstt_enet.c src/enet_vsock.c src/dnstt_session.c src/dnstt_tunnels.c src/dnstt_udp_relay.c src/pacer.c third_party/enet/callbacks.c third_party/enet/compress.c third_party/enet/host.c third_party/enet/list.c third_party/enet/packet.c third_party/enet/peer.c third_party/enet/protocol.c
CLIENT_SRC = $(SRC) src/dnstt_decoy.c
INC = -Isrc -Ithird_party/enet/include -I$(NC)/include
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
test: $(SRC) src/dnstt_decoy.c tests/test_main.c tests/test_decoy.c libnoise.a
	$(CC) $(CFLAGS) $(INC) -o /tmp/test_decoy src/base32.c src/dnstt_dns.c src/dnstt_decoy.c tests/test_decoy.c -lpthread && /tmp/test_decoy
	$(CC) $(CFLAGS) $(INC) -o /tmp/test_slowdns_c src/base32.c src/dnstt_dns.c tests/test_main.c && /tmp/test_slowdns_c
	$(CC) $(CFLAGS) $(INC) -o /tmp/test_pacer src/pacer.c tests/test_pacer.c -lpthread && /tmp/test_pacer
	$(CC) $(CFLAGS) $(INC) -o /tmp/test_settings $(SRC) tests/test_settings.c libnoise.a -lpthread && /tmp/test_settings
	$(CC) $(CFLAGS) $(INC) -o /tmp/test_enet $(SRC) tests/test_enet.c libnoise.a -lpthread && /tmp/test_enet
	$(CC) $(CFLAGS) $(INC) -o /tmp/test_psk src/dnstt_psk.c tests/test_psk.c libnoise.a -lpthread && /tmp/test_psk
	$(CC) $(CFLAGS) $(INC) -o /tmp/test_e2e $(SRC) tests/test_e2e.c libnoise.a -lpthread && /tmp/test_e2e
	$(CC) $(CFLAGS) $(INC) -o /tmp/test_modes src/base32.c src/dnstt_dns.c tests/test_modes.c && /tmp/test_modes
	$(CC) $(CFLAGS) $(INC) -o /tmp/test_server_dns src/base32.c src/dnstt_dns.c tests/test_server_dns.c && /tmp/test_server_dns
	$(CC) $(CFLAGS) $(INC) -o /tmp/test_server_e2e $(SRV_SRC) tests/test_server_e2e.c libnoise.a -lpthread && /tmp/test_server_e2e
	$(CC) $(CFLAGS) $(INC) -o /tmp/test_carrier_e2e $(SRV_SRC) tests/test_carrier_e2e.c libnoise.a -lpthread && /tmp/test_carrier_e2e
	$(CC) $(CFLAGS) $(INC) -o /tmp/test_server_stress $(SRV_SRC) tests/test_server_stress.c libnoise.a -lpthread && /tmp/test_server_stress
	$(CC) $(CFLAGS) $(INC) -o /tmp/test_udp_relay $(SRV_SRC) tests/test_udp_relay.c libnoise.a -lpthread && /tmp/test_udp_relay
	$(CC) $(CFLAGS) $(INC) -o /tmp/test_dgram src/dnstt_dgram.c src/dnstt_psk.c src/dnstt_dns.c src/base32.c tests/test_dgram.c libnoise.a -lpthread && /tmp/test_dgram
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
	$(CC) $(CFLAGS) $(INC) -o /tmp/test_perf_bugfix $(filter-out src/dnstt_server.c,$(SRV_SRC)) tests/test_perf_bugfix.c libnoise.a -lpthread && /tmp/test_perf_bugfix
	$(CC) $(CFLAGS) $(INC) -o /tmp/test_dgram_starvation $(filter-out src/dnstt_session.c,$(SRC)) tests/test_dgram_starvation.c libnoise.a -lpthread && /tmp/test_dgram_starvation
# Cross-compile Android arm64 (dipakai GitHub Actions; NDK harus terpasang).
# Hasil: android/app/src/main/jniLibs/arm64-v8a/libembengdns.so (executable PIE)
android-arm64:
	@test -n "$$ANDROID_NDK_HOME" || (echo "ANDROID_NDK_HOME belum diset" && exit 1)
	$(MAKE) clean
	$(MAKE) CC="$$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android26-clang" \
		CFLAGS="-O3 -flto -Wall -Wextra -std=c11 -fvisibility=hidden -DNDEBUG -fPIE -pie" LDLIBS= embengdns
	mkdir -p android/app/src/main/jniLibs/arm64-v8a
	cp embengdns android/app/src/main/jniLibs/arm64-v8a/libembengdns.so
	@echo "OK: android/app/src/main/jniLibs/arm64-v8a/libembengdns.so"

# Varian 32-bit untuk HP lama/murah (armeabi-v7a). Kode C kita portabel
# (noise-c pakai arch_ref64), jadi cukup ganti target clang saja.
android-armv7:
	@test -n "$$ANDROID_NDK_HOME" || (echo "ANDROID_NDK_HOME belum diset" && exit 1)
	$(MAKE) clean
	$(MAKE) CC="$$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/armv7a-linux-androideabi26-clang" \
		CFLAGS="-O3 -flto -Wall -Wextra -std=c11 -fvisibility=hidden -DNDEBUG -fPIE -pie" LDLIBS= GOLD_ARCH=arch_32 embengdns
	mkdir -p android/app/src/main/jniLibs/armeabi-v7a
	cp embengdns android/app/src/main/jniLibs/armeabi-v7a/libembengdns.so
	@echo "OK: android/app/src/main/jniLibs/armeabi-v7a/libembengdns.so"

# Dua-duanya: APK universal (semua HP ARM).
android-all: android-arm64 android-armv7
clean:
	rm -f embengdns libembengdns.so slowdns-c libnoise.a
