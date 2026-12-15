package com.embengdns.v3

import tech.kwik.core.QuicClientConnection
import tech.kwik.core.QuicStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.URI
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

/**
 * Klien DoH3 (DNS-over-HTTPS/3, RFC 8484 di atas HTTP/3 RFC 9114)
 * minimal di atas Kwik.
 *
 * Kenapa ditulis sendiri: add-on HTTP/3 resmi Kwik (Flupke) memakai
 * java.net.http yang TIDAK ada di Android. Yang dibutuhkan di sini
 * sempit: satu POST /dns-query per kueri DNS, jadi cukup subset:
 * - ALPN "h3", stream kontrol + SETTINGS kosong, stream QPACK
 *   encoder/decoder kosong (tanpa tabel dinamis, RFC 9204).
 * - Header request: QPACK literal/indexed statis saja.
 * - Respons: baca frame HEADERS (dilewati, status dicek bila terbaca
 *   polos) + DATA (body = pesan DNS), frame lain dilewati.
 *
 * Proxy lokal yang sama dengan DoQ (DoqProxy, 127.0.0.1:18082);
 * ID DNS sudah di-nol-kan proxy (anjuran RFC 8484 juga).
 * Fallback berlapis di pemanggil: DoH3 gagal -> DoQ -> UDP biasa.
 *
 * CATATAN LISENSI: Kwik = LGPL-3.0, sama seperti jalur DoQ.
 */
class Doh3Client(
    private val sni: String = "dns.adguard-dns.com",
    private val port: Int = 443,
    private val path: String = "/dns-query",
) : DoqClient {

    @Volatile private var connection: QuicClientConnection? = null
    @Volatile private var controlStreams: List<QuicStream> = emptyList()
    private val connectLock = Any()
    private val ioPool = Executors.newCachedThreadPool { r ->
        Thread(r, "doh3-io").apply { isDaemon = true }
    }

    private fun ensureConnected(timeoutMs: Int): QuicClientConnection? {
        connection?.let { if (it.isConnected) return it }
        synchronized(connectLock) {
            connection?.let { if (it.isConnected) return it }
            val conn = try {
                QuicClientConnection.newBuilder()
                    .uri(URI.create("https://$sni:$port"))
                    .applicationProtocol("h3")
                    .build()
            } catch (_: Exception) {
                return null
            }
            val ok = try {
                val f = ioPool.submit<Boolean> {
                    try {
                        conn.connect()
                        if (!conn.isConnected) return@submit false
                        // Stream unidireksional wajib HTTP/3: kontrol
                        // (0x00 + SETTINGS kosong), QPACK encoder (0x02),
                        // QPACK decoder (0x03). Dibiarkan terbuka selama
                        // koneksi hidup; menutupnya = error protokol.
                        val ctrl = conn.createStream(false)
                        ctrl.outputStream.write(byteArrayOf(0x00, 0x04, 0x00))
                        ctrl.outputStream.flush()
                        val enc = conn.createStream(false)
                        enc.outputStream.write(0x02)
                        enc.outputStream.flush()
                        val dec = conn.createStream(false)
                        dec.outputStream.write(0x03)
                        dec.outputStream.flush()
                        controlStreams = listOf(ctrl, enc, dec)
                        true
                    } catch (_: Exception) { false }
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
                out.write(H3Framing.request(sni, path, wire))
                out.close() // FIN sesudah DATA
                H3Framing.readResponse(stream.inputStream)
            } catch (_: Exception) {
                try { stream.abortReading(0L) } catch (_: Exception) {}
                null
            }
        }
        return try {
            future.get(timeoutMs.toLong(), TimeUnit.MILLISECONDS)
        } catch (_: TimeoutException) {
            future.cancel(true)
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
        controlStreams = emptyList()
        try { conn.close() } catch (_: Exception) {}
    }

    override fun close() {
        connection?.let { try { it.close() } catch (_: Exception) {} }
        connection = null
        controlStreams = emptyList()
        ioPool.shutdownNow()
    }
}

/**
 * Klien gabungan: utama gagal -> cadangan, per kueri. Perpindahan
 * ke cadangan (dan pulihnya utama) dicatat sekali per perubahan
 * keadaan, bukan per kueri, supaya log tidak banjir.
 */
class FallbackDnsClient(
    private val primary: DoqClient,
    private val secondary: DoqClient,
    private val primaryLabel: String = "resolver utama",
    private val secondaryLabel: String = "resolver cadangan",
) : DoqClient {
    private val onSecondary =
        java.util.concurrent.atomic.AtomicBoolean(false)

    override fun query(wire: ByteArray, timeoutMs: Int): ByteArray? {
        primary.query(wire, timeoutMs)?.let {
            if (onSecondary.compareAndSet(true, false)) {
                TunnelLog.add("Resolver $primaryLabel pulih.")
            }
            return it
        }
        if (onSecondary.compareAndSet(false, true)) {
            TunnelLog.add(
                "Resolver $primaryLabel gagal — pindah ke $secondaryLabel."
            )
        }
        return secondary.query(wire, timeoutMs)
    }

    override fun close() {
        try { primary.close() } catch (_: Exception) {}
        try { secondary.close() } catch (_: Exception) {}
    }
}

/** Framing HTTP/3 + QPACK subset murni (bisa dites tanpa jaringan). */
object H3Framing {

    // Indeks tabel statis QPACK (RFC 9204 Lampiran A).
    private const val IDX_AUTHORITY = 0
    private const val IDX_PATH = 1
    private const val IDX_METHOD_POST = 20
    private const val IDX_SCHEME_HTTPS = 23
    private const val IDX_STATUS_200 = 25

    fun request(authority: String, path: String, body: ByteArray): ByteArray {
        val headers = ByteArrayOutputStream()
        headers.write(0x00); headers.write(0x00) // QPACK prefix: RIC=0, base=0
        headers.write(0x80 or IDX_METHOD_POST)
        headers.write(0x80 or IDX_SCHEME_HTTPS)
        writeLiteralNameRef(headers, IDX_AUTHORITY, authority)
        writeLiteralNameRef(headers, IDX_PATH, path)
        writeLiteral(headers, "content-type", "application/dns-message")
        writeLiteral(headers, "accept", "application/dns-message")
        writeLiteral(headers, "content-length", body.size.toString())
        val h = headers.toByteArray()
        val out = ByteArrayOutputStream()
        writeVarint(out, 0x01) // HEADERS
        writeVarint(out, h.size.toLong())
        out.write(h)
        writeVarint(out, 0x00) // DATA
        writeVarint(out, body.size.toLong())
        out.write(body)
        return out.toByteArray()
    }

    /** Baca respons: gabungan payload DATA; null bila status bukan 200
     *  (terbaca polos) atau stream korup/EOF sebelum DATA. */
    fun readResponse(input: InputStream): ByteArray? {
        val data = ByteArrayOutputStream()
        var sawData = false
        while (true) {
            val type = readVarint(input) ?: break
            val len = readVarint(input) ?: return null
            if (len < 0 || len > 1_000_000) return null
            val payload = readFully(input, len.toInt()) ?: return null
            when (type) {
                0L -> { sawData = true; data.write(payload) }
                1L -> {
                    val status = parseStatus(payload)
                    if (status != null && status != 200) return null
                }
                else -> { /* frame lain dilewati */ }
            }
        }
        return if (sawData && data.size() >= 12) data.toByteArray() else null
    }

    /** Status dari blok header QPACK bila terbaca tanpa Huffman/tabel
     *  dinamis; null = tidak diketahui (DATA yang menentukan). */
    fun parseStatus(block: ByteArray): Int? {
        var pos = 0
        // Prefix: Required Insert Count (prefix 8) + S + Delta Base (7).
        val ric = readPrefixedInt(block, pos, 8) ?: return null
        pos = ric.second
        if (pos >= block.size) return null
        val base = readPrefixedInt(block, pos, 7) ?: return null
        pos = base.second
        while (pos < block.size) {
            val b = block[pos].toInt() and 0xFF
            when {
                b and 0x80 != 0 -> { // indexed, prefix 7
                    val v = readPrefixedInt(block, pos, 7) ?: return null
                    if (v.first == IDX_STATUS_200) return 200
                    pos = v.second
                }
                b and 0x40 != 0 -> { // literal, name ref, prefix 4
                    val v = readPrefixedInt(block, pos, 4) ?: return null
                    pos = v.second
                    val s = readString(block, pos) ?: return null
                    pos = s.second
                }
                b and 0x20 != 0 -> { // literal, nama literal, prefix 3
                    val v = readPrefixedInt(block, pos, 3) ?: return null
                    pos = v.second
                    val name = readRaw(block, pos, v.first) ?: return null
                    pos = name.second
                    val s = readString(block, pos) ?: return null
                    pos = s.second
                }
                b and 0x10 != 0 -> { // indexed post-base, prefix 4
                    val v = readPrefixedInt(block, pos, 4) ?: return null
                    pos = v.second
                }
                else -> { // literal post-base name ref, prefix 3
                    val v = readPrefixedInt(block, pos, 3) ?: return null
                    pos = v.second
                    val s = readString(block, pos) ?: return null
                    pos = s.second
                }
            }
        }
        return null
    }

    private fun writeLiteralNameRef(out: ByteArrayOutputStream, index: Int, value: String) {
        // 01 N=0 + indeks prefix 4 bit.
        writePrefixedInt(out, 0x40, 4, index)
        writeString(out, value)
    }

    private fun writeLiteral(out: ByteArrayOutputStream, name: String, value: String) {
        // 001 N=0 + panjang nama prefix 3 bit, H=0.
        val n = name.toByteArray(Charsets.US_ASCII)
        writePrefixedInt(out, 0x20, 3, n.size)
        out.write(n)
        writeString(out, value)
    }

    private fun writeString(out: ByteArrayOutputStream, value: String) {
        val v = value.toByteArray(Charsets.US_ASCII)
        writePrefixedInt(out, 0x00, 7, v.size) // H=0
        out.write(v)
    }

    private fun writePrefixedInt(out: ByteArrayOutputStream, pattern: Int, prefixBits: Int, value: Int) {
        val max = (1 shl prefixBits) - 1
        if (value < max) {
            out.write(pattern or value)
            return
        }
        out.write(pattern or max)
        var rest = value - max
        while (rest >= 128) {
            out.write((rest % 128) + 128)
            rest /= 128
        }
        out.write(rest)
    }

    private fun readPrefixedInt(buf: ByteArray, start: Int, prefixBits: Int): Pair<Int, Int>? {
        if (start >= buf.size) return null
        val max = (1 shl prefixBits) - 1
        var value = buf[start].toInt() and max
        var pos = start + 1
        if (value < max) return value to pos
        var shift = 0
        while (true) {
            if (pos >= buf.size || shift > 28) return null
            val b = buf[pos].toInt() and 0xFF
            pos++
            value += (b and 0x7F) shl shift
            shift += 7
            if (b and 0x80 == 0) break
        }
        return value to pos
    }

    private fun readString(buf: ByteArray, start: Int): Pair<ByteArray, Int>? {
        val len = readPrefixedInt(buf, start, 7) ?: return null
        return readRaw(buf, len.second, len.first)
    }

    private fun readRaw(buf: ByteArray, start: Int, len: Int): Pair<ByteArray, Int>? {
        if (len < 0 || start + len > buf.size) return null
        return buf.copyOfRange(start, start + len) to (start + len)
    }

    private fun writeVarint(out: ByteArrayOutputStream, value: Long) {
        when {
            value < 64 -> out.write(value.toInt())
            value < 16384 -> {
                out.write(0x40 or (value ushr 8).toInt())
                out.write(value.toInt() and 0xFF)
            }
            value < 1073741824 -> {
                out.write(0x80 or (value ushr 24).toInt())
                out.write((value ushr 16).toInt() and 0xFF)
                out.write((value ushr 8).toInt() and 0xFF)
                out.write(value.toInt() and 0xFF)
            }
            else -> {
                out.write(0xC0 or (value ushr 56).toInt())
                for (i in 6 downTo 0) out.write((value ushr (i * 8)).toInt() and 0xFF)
            }
        }
    }

    private fun readVarint(input: InputStream): Long? {
        val first = input.read()
        if (first < 0) return null
        val len = 1 shl (first ushr 6)
        var value = (first and 0x3F).toLong()
        repeat(len - 1) {
            val b = input.read()
            if (b < 0) return null
            value = (value shl 8) or b.toLong()
        }
        return value
    }

    private fun readFully(input: InputStream, len: Int): ByteArray? {
        val buf = ByteArray(len)
        var off = 0
        while (off < len) {
            val n = try { input.read(buf, off, len - off) } catch (_: Exception) { -1 }
            if (n <= 0) return null
            off += n
        }
        return buf
    }
}
