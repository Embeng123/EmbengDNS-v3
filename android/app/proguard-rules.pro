# v2: JSch/SSH sudah dihapus (inner protocol kini proxy ber-auth, tanpa JSch),
# jadi aturan keep/dontwarn JSch, JZlib, dan BouncyCastle di bawah ini
# sudah dibuang — tidak ada lagi dependensi itu di APK.

# Method native (JNI) di kelas mana pun: namanya dicari dari sisi C,
# jadi tidak boleh diganti nama oleh R8.
-keepclasseswithmembernames class * {
    native <methods>;
}

# Jembatan JNI ke libembengtun.so (hev-socks5-tunnel).
-keep class com.embengdns.v3.Tun2socks { *; }

# Dependensi QUIC/IO mereferensikan kelas JDK desktop yang tidak ada di
# Android. Referensi itu opsional saat runtime, jadi cukup redam peringatan
# missing class R8 untuk tiga kelas persis ini; R8 tetap aktif.
-dontwarn sun.misc.Unsafe
-dontwarn sun.nio.ch.FileChannelImpl
-dontwarn java.lang.ClassValue
-dontwarn javax.crypto.spec.ChaCha20ParameterSpec
-dontwarn javax.naming.**
