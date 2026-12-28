// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Touhid Shaikh

package com.touhidshaikh.idbeam.core

import org.json.JSONObject
import java.io.File
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import kotlin.concurrent.thread

/**
 * A phone and watch without the hardware, for testing against a real daemon.
 * It uses the same protocol code as the apps. Commands arrive on stdin.
 */
fun newKey(): KeyPair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
fun KeyPair.pub() = Protocol.b64(public.encoded)
fun KeyPair.sign(b: ByteArray): ByteArray =
    Signature.getInstance("SHA256withECDSA").run { initSign(private); update(b); sign() }

fun main(args: Array<String>) {
    val address = args[0]
    val state = File(args[1]) // the scenario to apply to the next request
    val codeFile = File(args[2])
    val numberFile = File(args[3])
    val approve = newKey()
    val transport = newKey()
    val watch = newKey()
    val ssh = newKey()

    val hosts = Discovery.find(500)
    println("DISCOVERED ${hosts.size}")
    val p = HostLink.open(address, Protocol.PORT, null).use { l ->
        l.pair("Test phone", approve.pub(), transport.pub(), ssh.pub()) { codeFile.writeText(it) }
    }
    println("PAIRED ${p.user}")

    try {
        HostLink.open(address, Protocol.PORT, "00".repeat(32))
        println("FAIL wrong pin accepted")
    } catch (e: Exception) {
        println("PIN_OK ${e.javaClass.simpleName}")
    }
    try {
        HostLink.open(address, Protocol.PORT, p.hostFp).use { it.authenticate(p.deviceId, newKey()::sign) }
        println("FAIL wrong key accepted")
    } catch (e: NotPairedException) {
        println("AUTH_OK")
    }

    val dead = "127.0.0.9" // nothing listens to the whole loopback range on every system, so this is only slow or refused
    println("REACH ${Reach.first(listOf("no-such-host.invalid", address, dead), Protocol.PORT, p.hostFp).also { it.link.close() }.address == address}")
    println("PROBLEM ${Reach.problem("no-such-host.invalid", Protocol.PORT, p.hostFp)} | ${Reach.problem(address, 1, p.hostFp)} | " +
        "${Reach.problem(address, Protocol.PORT, "00".repeat(32))} | ${Reach.problem(address, Protocol.PORT, p.hostFp)}")
    val link = HostLink.open(address, Protocol.PORT, p.hostFp)
    link.authenticate(p.deviceId, transport::sign)
    println("READY")
    thread(isDaemon = true) {
        for (line in generateSequence(::readLine)) when (line) {
            "enroll-bad" -> Protocol.watchEnrollment(link.hostFp, link.sessionNonce, watch.pub(), "Test watch")
                .let { link.enrollWatch(it, Protocol.b64(transport.sign(Protocol.watchMessage(it)))) }
            "enroll" -> Protocol.watchEnrollment(link.hostFp, link.sessionNonce, watch.pub(), "Test watch")
                .let { link.enrollWatch(it, Protocol.b64(approve.sign(Protocol.watchMessage(it)))) }
            "unpair" -> link.unpair()
            else -> link.action(line)
        }
    }
    var last: Pair<String, String>? = null
    while (true) {
        val m = try {
            link.receive(60_000)
        } catch (e: Exception) {
            println("CLOSED"); return
        }
        when (m.optString("t")) {
            "ping" -> link.pong()
            "result" -> println("RESULT ${m.optString("kind")} ${m.optBoolean("ok")} ${m.optString("text")}")
            "cancel" -> println("CANCEL")
            "state" -> PcState.read(m.optJSONObject("state")!!).let { println("STATE ${it.describe(true)} port=${it.port} addresses=${it.addresses}") }
            "alert" -> println("ALERT ${m.optString("text")}")
            "request" -> {
                val r = ApprovalRequest.parse(m.getString("payload"), p.hostFp)
                println("REQUEST tier=${r.tier} match=${r.needsNumber} watch=${r.watchMayApprove} timed=${r.mayBeTimed} script=[${r.script}] rule=${r.rule} first=${r.first} reason=${r.reason} kind=${r.kind} note=${r.note} ssh=${r.ssh?.title} user=${r.user} cmd=${r.command}")
                val mode = state.readText().trim()
                if (mode == "silent") continue
                link.seen(r.id)
                val n = if (r.needsNumber || mode.startsWith("script")) { Thread.sleep(700); numberFile.readText().trim() } else ""
                fun sig(k: KeyPair, match: String = n, payload: String = r.payload, decision: String = "approve") =
                    Protocol.b64(k.sign(Protocol.approveMessage(decision, match, payload)))
                if (r.kind == "ssh" && mode in setOf("approve", "watch")) {
                    link.respond(r.id, "approve", "", "phone", Protocol.b64((if (mode == "approve") ssh else watch).sign(r.sshData!!)))
                    continue
                }
                if (r.kind == "otp" && mode == "approve") {
                    link.respond(r.id, "approve", "123456", "phone", sig(approve, "123456"))
                    continue
                }
                when (mode) {
                    "approve-slow" -> { Thread.sleep(1500); link.respond(r.id, "approve", n, "phone", sig(approve)) }
                    "otp-swapped" -> link.respond(r.id, "approve", "666666", "phone", sig(approve, "123456"))
                    "otp-text" -> link.respond(r.id, "approve", "rm -rf", "phone", sig(approve, "rm -rf"))
                    "script" -> link.respond(r.id, "approve-script", n, "phone", sig(approve, decision = "approve-script"))
                    "script-no-number" -> link.respond(r.id, "approve-script", "", "phone", sig(approve, "", decision = "approve-script"))
                    "script-stretched" -> link.respond(r.id, "approve-script", n, "phone", sig(approve))
                    "script-watch" -> link.respond(r.id, "approve-script", n, "watch", sig(watch, decision = "approve-script"))
                    "approve-10m" -> link.respond(r.id, "approve-10m", n, "phone", sig(approve, decision = "approve-10m"))
                    // a plain approval must not be stretched to ten minutes on the way
                    "stretched" -> link.respond(r.id, "approve-10m", n, "phone", sig(approve))
                    "approve" -> link.respond(r.id, "approve", n, "phone", sig(approve))
                    "team" -> "Fix \u00fcber-urgent \"outage\"".let { why ->
                        link.respond(r.id, "approve-team", n, "phone", Protocol.b64(approve.sign(Protocol.teamMessage(n, why, r.payload))), why)
                    }
                    "watch" -> link.respond(r.id, "approve", n, "watch", sig(watch))
                    "watch-as-phone" -> link.respond(r.id, "approve", n, "phone", sig(watch))
                    "transport-key" -> link.respond(r.id, "approve", n, "phone", sig(transport))
                    "no-signature" -> link.respond(r.id, "approve", n)
                    "wrong-number" -> { val w = if (n == "11") "12" else "11"; link.respond(r.id, "approve", w, "phone", sig(approve, w)) }
                    "tampered" -> link.respond(r.id, "approve", n, "phone", sig(approve, n, r.payload.replace("whoami", "true")+" "))
                    "replay" -> link.respond(r.id, "approve", n, "phone", last!!.second)
                    "deny", "report" -> link.respond(r.id, mode)
                    "wait" -> {}
                }
                if (mode == "approve") last = r.id to sig(approve)
            }
        }
    }
}
