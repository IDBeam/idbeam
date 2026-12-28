// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Touhid Shaikh

package com.touhidshaikh.idbeam.core

import org.json.JSONObject
import java.net.DatagramPacket
import java.net.DatagramSocket

/** What the PC last said about itself. */
data class PcState(
    val power: String, val desktop: Boolean, val locked: Boolean, val macs: List<String>,
    /** The PC's Bluetooth address, if it accepts connections that way. */
    val bt: String = "",
    /** The PC locks itself when this phone leaves Bluetooth range. */
    val walk: Boolean = false,
    /** sudo on the PC asks IDBeam. Older versions do not say, so assume yes. */
    val sudo: Boolean = true,
    /** A script that may use sudo without asking right now. */
    val script: String = "",
    /** Where else this PC can be reached, for example over a VPN. */
    val addresses: List<String> = emptyList(),
    val port: Int = 0,
) {
    /** One short line, given whether the PC is connected right now. */
    fun describe(connected: Boolean): String = when {
        power == "sleeping" -> "Asleep"
        power == "off" -> "Shut down"
        !connected -> "Not reachable"
        !desktop -> "On, nobody signed in"
        locked -> "Locked"
        else -> "Unlocked"
    }

    companion object {
        fun read(j: JSONObject): PcState {
            val macs = j.optJSONArray("macs")
            val addrs = j.optJSONArray("addrs")
            return PcState(
                j.optString("power"), j.optBoolean("desktop"), j.optBoolean("locked"),
                if (macs == null) emptyList() else (0 until minOf(macs.length(), 8)).map { macs.getString(it) },
                j.optString("bt"), j.optBoolean("walk"),
                if (j.has("sudo")) j.optBoolean("sudo") else true,
                j.optString("script"),
                if (addrs == null) emptyList() else (0 until minOf(addrs.length(), 8)).map { addrs.getString(it) },
                j.optInt("port"),
            )
        }
    }
}

object WakeOnLan {
    /** Broadcasts the standard "magic packet". There is never a reply. */
    fun send(macs: List<String>) = DatagramSocket().use { s ->
        s.broadcast = true
        for (mac in macs) {
            val m = packet(mac) ?: continue
            for (a in Discovery.broadcastAddresses()) {
                runCatching { s.send(DatagramPacket(m, m.size, a, 9)) }
            }
        }
    }

    fun packet(mac: String): ByteArray? {
        val b = mac.split(":").map { it.toIntOrNull(16)?.toByte() ?: return null }
        if (b.size != 6) return null
        return ByteArray(6) { -1 } + ByteArray(96) { b[it % 6] }
    }
}
