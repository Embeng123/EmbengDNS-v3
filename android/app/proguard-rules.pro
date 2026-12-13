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
