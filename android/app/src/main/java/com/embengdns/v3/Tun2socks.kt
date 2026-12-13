package com.embengdns.v3

import android.content.Context
import java.io.File

/**
 * Jembatan ke hev-socks5-tunnel (C) lewat JNI libembengtun.so:
 * nativeStart(configPath, tunFd) menjalankan hev_socks5_tunnel_main() di
 * thread native; nativeStop() memanggil hev_socks5_tunnel_quit().
 * Bridge JNI-nya ada di android/tun2socks/jni/ (lihat README-6B.md).
 * Bila .so belum ada, start() mengembalikan false dan service tetap
 * berjalan dalam mode SOCKS saja.
 */
object Tun2socks {
    private var loaded = false
    private var started = false

    init {
        loaded = try {
            System.loadLibrary("embengtun")
            true
        } catch (_: Throwable) {
            false
        }
    }

    private external fun nativeStart(configPath: String, fd: Int): Int
    private external fun nativeStop()

    fun start(context: Context, tunFd: Int, socksPort: Int): Boolean {
        if (!loaded) return false
        return try {
            val config = File(context.filesDir, "hev.yml")
            // Alamat tunnel hev WAJIB sama dengan alamat TUN di
            // EmbengVpnService (10.0.0.2 + fd00::2). Tanpa baris
            // ipv4/ipv6 ini hev memakai bawaan 198.18.0.1/fc00::1;
            // paket IPv6 dari TUN fd00::2 lalu tidak cocok dengan
            // alamat tunnel hev dan bisa dibuang sebelum jadi
            // asosiasi SOCKS5 — browser WebRTC tidak pernah jatuh
            // ke IPv4 dan paket TURN tidak sampai SocksServer.
            config.writeText(
                """
                tunnel:
                  mtu: 1500
                  ipv4: 10.0.0.2
                  ipv6: 'fd00::2'
                socks5:
                  port: $socksPort
                  address: 127.0.0.1
                  udp: 'udp'
                misc:
                  log-level: info
                """.trimIndent()
            )
            val rc = nativeStart(config.absolutePath, tunFd)
            started = rc == 0
            started
        } catch (_: Throwable) {
            false
        }
    }

    fun stop() {
        /* Selalu panggil nativeStop bila library termuat, walau started
         * false — flag Kotlin bisa tidak sinkron dengan status sesi di
         * JNI (misal start gagal di tengah jalan), dan nativeStop yang
         * menutup fd TUN. nativeStop aman dipanggil saat idle (no-op). */
        if (loaded) {
            try { nativeStop() } catch (_: Throwable) {}
        }
        started = false
    }
}
