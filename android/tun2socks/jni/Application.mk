# Samakan dengan proyek Android: minSdk 26 (android/app/build.gradle.kts),
# dua ABI wajib: arm64-v8a (HP modern) + armeabi-v7a (HP lama).
APP_OPTIM := release
APP_PLATFORM := android-26
APP_ABI := arm64-v8a armeabi-v7a
# LWIP_ERRNO_STDINCLUDE: di Android, cc.h lwip memilih jalur LWIP_UNIX_ANDROID
# yang TIDAK menyetel define ini, sehingga lwip/errno.h memakai
# #include LWIP_ERRNO_INCLUDE — nama file-nya kemakan makro errno milik
# bionic ((*__errno())) dan compiler gagal ("'(*__errno()).h' file not
# found", run #18). Menyetelnya di sini memaksa jalur #include <errno.h>
# langsung untuk semua modul yang menyentuh header lwip.
APP_CFLAGS := -O2 -DLWIP_ERRNO_STDINCLUDE=1
# Semua kode C murni (hev + bridge); tidak perlu runtime C++.
APP_STL := none
NDK_TOOLCHAIN_VERSION := clang
