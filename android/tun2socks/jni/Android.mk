# Build libembengtun.so = bridge JNI kita + hev-socks5-tunnel 2.11.0 (statis).
#
# Kenapa tidak pakai Android.mk bawaan hev? Karena di tag 2.11.0 file itu
# merujuk modul statis bernama "yaml lwip hev-task-system", padahal modul
# submodule-nya sendiri bernama "libyaml liblwip libhev-task-system" —
# tidak konsisten, rawan gagal di ndk-build. Di sini Android.mk submodule
# dipakai apa adanya (mereka self-contained), dan modul inti hev + bridge
# didefinisikan sendiri dengan nama modul yang benar.
#
# Kenapa src/hev-jni.c dibuang? File itu (aktif di build Android) memasang
# JNI_OnLoad yang FindClass("hev/htproxy/TProxyService") + RegisterNatives
# method TProxyStartService/TProxyStopService — class itu tidak ada di APK
# kita, FindClass akan NULL dan RegisterNatives bisa crash saat library
# dimuat. Kontrak JNI kita diemban embengtun_jni.c sendiri.
#
# HEV_DIR wajib menunjuk checkout hev-socks5-tunnel (dengan submodule).
# Contoh:
#   ndk-build NDK_PROJECT_PATH=<proyek>/android/tun2socks \
#             HEV_DIR=/path/ke/hev-socks5-tunnel

ifndef HEV_DIR
$(error HEV_DIR belum di-set — arahkan ke checkout hev-socks5-tunnel 2.11.0)
endif

# --- Submodule hev: pakai Android.mk mereka sendiri (modul statis) ---
include $(HEV_DIR)/third-part/yaml/Android.mk
include $(HEV_DIR)/third-part/lwip/Android.mk
include $(HEV_DIR)/third-part/hev-task-system/Android.mk

# --- Inti hev-socks5-tunnel sebagai library statis ---
LOCAL_PATH := $(HEV_DIR)
SRCDIR := $(LOCAL_PATH)/src

include $(CLEAR_VARS)
include $(LOCAL_PATH)/build.mk
LOCAL_MODULE := hev-socks5-tunnel
# Semua *.c di src/ (termasuk src/core submodule) kecuali hev-jni.c.
# File tunnel OS lain (freebsd/macos/netbsd) aman ikut: bodinya di-guard
# #if per-OS dan jadi file kosong di Linux/Android.
LOCAL_SRC_FILES := $(patsubst $(SRCDIR)/%,src/%,\
    $(filter-out $(SRCDIR)/hev-jni.c,$(SRCFILES)))
LOCAL_C_INCLUDES := \
	$(LOCAL_PATH)/include \
	$(LOCAL_PATH)/src/misc \
	$(LOCAL_PATH)/src/core/include \
	$(LOCAL_PATH)/third-part/yaml/include \
	$(LOCAL_PATH)/third-part/lwip/src/include \
	$(LOCAL_PATH)/third-part/lwip/src/ports/include \
	$(LOCAL_PATH)/third-part/hev-task-system/include
LOCAL_CFLAGS += -DFD_SET_DEFINED -DSOCKLEN_T_DEFINED $(VERSION_CFLAGS)
ifeq ($(TARGET_ARCH_ABI),armeabi-v7a)
LOCAL_CFLAGS += -mfpu=neon
endif
LOCAL_STATIC_LIBRARIES := libyaml liblwip libhev-task-system
include $(BUILD_STATIC_LIBRARY)

# --- Bridge kita: satu-satunya .so yang dikirim ke APK ---
# JANGAN pakai $(call my-dir) di sini: di CI (NDK r30, APP_BUILD_SCRIPT
# dari baris perintah) my-dir teresolusi ke folder build/core NDK,
# sehingga make mencari embengtun_jni.c di tempat yang salah
# ("No rule to make target '.../build/core/embengtun_jni.c'", run #17).
# NDK_PROJECT_PATH selalu kita set eksplisit dari workflow — pakai itu.
LOCAL_PATH := $(NDK_PROJECT_PATH)/jni

include $(CLEAR_VARS)
LOCAL_MODULE := embengtun
LOCAL_SRC_FILES := embengtun_jni.c
LOCAL_C_INCLUDES := $(HEV_DIR)/include
LOCAL_STATIC_LIBRARIES := hev-socks5-tunnel
LOCAL_LDLIBS := -llog
include $(BUILD_SHARED_LIBRARY)
