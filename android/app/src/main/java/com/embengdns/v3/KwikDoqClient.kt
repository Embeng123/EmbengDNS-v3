package com.embengdns.v3

import tech.kwik.core.QuicClientConnection
import java.net.URI
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

/**
 * Klien DoQ di atas Kwik (QUIC murni Java, tech.kwik:kwik).
 *
 * Satu koneksi QUIC persisten; tiap kueri = satu stream
 * bidireksional baru (RFC 9250), ditutup sesudah jawaban dibaca.
 * Koneksi yang mati dibangun ulang malas (lazy) pada kueri berikutnya.
 *
 * CATATAN LISENSI: Kwik = LGPL-3.0. Lihat DESAIN-V3-DOQ.md — ini jalur
 * prototipe tercepat buat buktiin ilped; keputusan lisensi/closed-source
 * harus diambil sebelum APK v3 dibagikan.
 */
class KwikDoqClient(
    private val host: String = "223.5.5.5",
    private val port: Int = 853,
    private val sni: String = "dns.alidns.com",
) : DoqClient {

    @Volatile private var connection: QuicClientConnection? = null
    private val connectLock = Any()
    private val ioPool = Executors.newCachedThreadPool { r ->
        Thread(r, "doq-io").apply { isDaemon = true }
    }

    private fun ensureConnected(timeoutMs: Int): QuicClientConnection? {
        connection?.let { if (it.isConnected) return it }
        synchronized(connectLock) {
            connection?.let { if (it.isConnected) return it }
            val conn = try {
                QuicClientConnection.newBuilder()
                    // URI memakai nama resmi supaya SNI + verifikasi
                    // sertifikat benar (tes lapangan q memakai
                    // SNI resmi penyedia). Resolusi nama
                    // ini lewat DNS sistem sekali saat konek; bila
                    // hasilnya IP lain milik penyedia yang sama,
                    // DoQ-nya tetap penyedia itu. Risiko: resolusi dibelokkan
                    // operator — mitigasi tahap berikut: URI IP +
                    // SNI eksplisit bila API Kwik mendukungnya.
                    .uri(URI.create("https://$sni:$port"))
                    .applicationProtocol("doq")
                    .build()
            } catch (_: Exception) {
                return null
            }
            val ok = try {
                val f = ioPool.submit<Boolean> {
                    try { conn.connect(); conn.isConnected } catch (_: Exception) { false }
                }
                f.get(timeoutMs.toLong(), TimeUnit.MILLISECONDS)
            } catch (_: TimeoutException) {
                false
            } catch (_: Exception) {
                false
            }
            if (!ok) {
                try { conn.close() } catch (_: Exception) {}
                return null
            }
            connection = conn
            return conn
        }
    }

    override fun query(wire: ByteArray, timeoutMs: Int): ByteArray? {
        val conn = ensureConnected(timeoutMs) ?: return null
        val future = ioPool.submit<ByteArray?> {
            val stream = conn.createStream(true)
            try {
                val out = stream.outputStream
                out.write(DoqFraming.frame(wire))
                out.close() // FIN: satu kueri per stream (RFC 9250)
                val input = stream.inputStream
                DoqFraming.readFramed { b, off, len -> input.read(b, off, len) }
            } catch (_: Exception) {
                try { stream.abortReading(0L) } catch (_: Exception) {}
                null
            }
        }
        return try {
            future.get(timeoutMs.toLong(), TimeUnit.MILLISECONDS)
        } catch (_: TimeoutException) {
            future.cancel(true)
            // Stream macet bisa berarti koneksi mati; buang koneksi
            // supaya kueri berikutnya handshake ulang, bukan antre di
            // koneksi zombie.
            dropConnection(conn)
            null
        } catch (_: Exception) {
            null
        }
    }

    private fun dropConnection(conn: QuicClientConnection) {
        synchronized(connectLock) {
            if (connection === conn) connection = null
        }
        try { conn.close() } catch (_: Exception) {}
    }

    override fun close() {
        connection?.let { try { it.close() } catch (_: Exception) {} }
        connection = null
        ioPool.shutdownNow()
    }
}
