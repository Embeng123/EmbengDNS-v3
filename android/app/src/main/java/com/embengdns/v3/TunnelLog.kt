package com.embengdns.v3

import android.util.Log
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** Log lengkap bersama ala Termux: service + mesin menulis, activity menampilkan. */
object TunnelLog {
    private const val TAG = "EmbengDNS"
    private val lines = StringBuilder()
    @Volatile var listener: ((String) -> Unit)? = null

    /** false = log dijeda dari UI: baris baru dibuang, tidak disimpan/ditampilkan. */
    @Volatile var enabled = true

    // Jam HH:MM:SS di tiap baris log (batch "semua", 2026-12-12).
    // Satu formatter bersama — aman karena add() @Synchronized.
    private val timeFmt = SimpleDateFormat("HH:mm:ss", Locale.getDefault())

    @Synchronized
    fun add(msg: String) {
        if (!enabled) return
        val line = "[${timeFmt.format(Date())}] $msg"
        Log.i(TAG, line)
        lines.append(line).append('\n')
        if (lines.length > 100000) lines.delete(0, lines.length - 100000)
        listener?.invoke(lines.toString())
    }

    @Synchronized
    fun text(): String = lines.toString()

    /** Kosongkan log yang tersimpan dan perbarui tampilan. */
    @Synchronized
    fun clear() {
        lines.setLength(0)
        listener?.invoke("")
    }
}
