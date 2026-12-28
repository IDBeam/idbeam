// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Touhid Shaikh

package com.touhidshaikh.idbeam.core

import java.io.Closeable
import java.io.IOException
import java.net.ConnectException
import java.net.NoRouteToHostException
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLException
import kotlin.concurrent.thread

/** Finds the way to a PC that has several addresses: at home, in the office, over a VPN. */
object Reach {
    class Found(val link: HostLink, val address: String)

    private class Try(val address: String, val link: HostLink?, val error: Exception?)

    /**
     * Tries every address, each a moment after the one before, and keeps the first
     * that is really this PC. Another machine that happens to have the same private
     * address fails the certificate check and is ignored.
     */
    fun first(addresses: List<String>, port: Int, fp: String, stepMs: Long = 300): Found {
        val list = addresses.filter { it.isNotBlank() }.distinct().take(10)
        if (list.isEmpty()) throw IOException("No network address yet")
        val done = LinkedBlockingQueue<Try>()
        val lock = Any()
        var over = false
        list.forEachIndexed { i, a ->
            thread(isDaemon = true, name = "idbeam-try") {
                Thread.sleep(i * stepMs)
                if (synchronized(lock) { over }) return@thread
                val t = try {
                    Try(a, HostLink.open(a, port, fp), null)
                } catch (e: Exception) {
                    Try(a, null, e)
                }
                // Whoever comes second closes the door behind them.
                val late = synchronized(lock) { if (over) true else { done.add(t); false } }
                if (late) (t.link as Closeable?)?.close()
            }
        }
        var why: Exception? = null
        repeat(list.size) {
            val t = done.poll(20, TimeUnit.SECONDS) ?: return@repeat
            if (t.link != null) {
                val extra = synchronized(lock) { over = true; done.toList() }
                extra.forEach { it.link?.close() }
                return Found(t.link, t.address)
            }
            if (why == null) why = t.error
        }
        synchronized(lock) { over = true }
        throw why ?: IOException("No address answered")
    }

    /** Tries one address and says what is wrong in words, or returns null if it works. */
    fun problem(address: String, port: Int, fp: String): String? = try {
        HostLink.open(address, port, fp).close()
        null
    } catch (e: Exception) {
        explain(e, port)
    }

    fun explain(e: Exception, port: Int): String = when {
        e is UnknownHostException -> "This name was not found. Is the VPN on?"
        e is SocketTimeoutException -> "No answer. The VPN may be off, or a firewall blocks port $port."
        e is NoRouteToHostException -> "This network has no way there. Is the VPN on?"
        e is ConnectException && e.message.orEmpty().contains("refused", ignoreCase = true) ->
            "The computer answers, but IDBeam is not running on it or uses another port."
        e is ConnectException -> "No way there from this network. Is the VPN on?"
        e is SSLException && generateSequence<Throwable>(e) { it.cause }.any { it.message.orEmpty().contains("not the paired PC") } ->
            "A different computer has this address."
        else -> "The PC closed the connection. It may only accept other networks."
    }
}
