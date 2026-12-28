// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Touhid Shaikh

package com.touhidshaikh.idbeam.core

import org.json.JSONObject
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64

/** The wire format. It must stay in step with linux/protocol.go. */
object Protocol {
    const val VERSION = 1
    const val PORT = 47800
    const val MAX_FRAME = 64 * 1024
    const val DISCOVER = "IDBEAM-DISCOVER v1"

    // A different label per purpose stops a signature from being reused elsewhere.
    private const val APPROVE = "IDBEAM-APPROVE-v1\n"
    private const val TEAM = "IDBEAM-TEAM-v1\n"
    private const val AUTH = "IDBEAM-AUTH-v1\n"
    private const val WATCH = "IDBEAM-WATCH-v1\n"
    private const val SAS = "IDBEAM-SAS-v1\n"
    private const val COMMIT = "IDBEAM-COMMIT-v1\n"

    fun approveMessage(decision: String, match: String, payload: String) =
        (APPROVE + decision + "\n" + match + "\n" + payload).toByteArray()
    /** The first of two people also signs the reason, encoded so that no text can imitate the rest. */
    fun teamMessage(match: String, reason: String, payload: String) =
        (TEAM + match + "\n" + b64(reason.toByteArray()) + "\n" + payload).toByteArray()
    fun authMessage(hostFp: String, nonce: String) = (AUTH + hostFp + "\n" + nonce).toByteArray()
    fun watchMessage(payload: String) = (WATCH + payload).toByteArray()

    fun commitment(nonce: String, approveKey: String, transportKey: String, sshKey: String, name: String): String =
        hex(sha256("$COMMIT$nonce\n$approveKey\n$transportKey\n$sshKey\n$name".toByteArray()))

    /** Six digits that match on both ends only if nobody sits in between. */
    fun pairCode(
        hostFp: String, approveKey: String, transportKey: String, sshKey: String,
        phoneNonce: String, pcNonce: String, name: String,
    ): String {
        val h = sha256("$SAS$hostFp\n$approveKey\n$transportKey\n$sshKey\n$phoneNonce\n$pcNonce\n$name".toByteArray())
        var n = 0L
        for (i in 0 until 4) n = (n shl 8) or (h[i].toLong() and 0xff)
        return (n % 1_000_000).toString().padStart(6, '0')
    }

    fun watchEnrollment(hostFp: String, sessionNonce: String, watchKey: String, name: String): String =
        JSONObject().put("host", hostFp).put("nonce", sessionNonce).put("key", watchKey).put("name", name).toString()

    fun randomNonce(): String = hex(ByteArray(32).also { SecureRandom().nextBytes(it) })
    fun sha256(b: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(b)
    fun hex(b: ByteArray): String = b.joinToString("") { "%02x".format(it.toInt() and 0xff) }
    fun b64(b: ByteArray): String = Base64.getEncoder().encodeToString(b)
}

/**
 * One thing to approve. [payload] is the exact text that gets signed, and every
 * other field is read from it, so the screen can only show what is signed.
 */
class ApprovalRequest private constructor(
    val payload: String,
    val id: String,
    val host: String,
    val hostName: String,
    val kind: String,
    val user: String,
    val command: String,
    val cwd: String,
    val tty: String,
    val tier: String,
    val needsNumber: Boolean,
    val watchMayApprove: Boolean,
    val ttlSeconds: Int,
    val mayBeTimed: Boolean,
    /** Reported by the program that asked. Useful, but not proof of anything. */
    val note: String,
    /** For SSH: the bytes to sign, and what this phone itself reads in them. */
    val sshData: ByteArray?,
    val ssh: SshPurpose?,
    /** The script this command belongs to, if it may be allowed as a whole. Reported by the script itself. */
    val script: String,
    /** The team rule that asks for a second person, or empty. */
    val rule: String,
    /** For the second person: whose phone approved first, and the reason that was given. */
    val first: String,
    val reason: String,
) {
    /** This phone's owner asked for the command, and someone else must agree too. */
    val needsReason get() = rule.isNotEmpty() && kind == "sudo"

    /** Someone else asked for the command, and already approved it. */
    val isSecond get() = kind == "second"

    companion object {
        /**
         * Rejects a request that names another PC. Without this, one paired PC
         * could pass off its own request as coming from a different one.
         */
        fun parse(payload: String, expectedHost: String): ApprovalRequest {
            val j = JSONObject(payload)
            val kind = j.getString("kind")
            val data = if (kind == "ssh") Base64.getDecoder().decode(j.getString("data")) else null
            val r = ApprovalRequest(
                payload, j.getString("id"), j.getString("host"), j.getString("name"), kind,
                j.getString("user"), j.getString("command"), j.getString("cwd"), j.getString("tty"),
                j.getString("tier"), j.getBoolean("match"), j.getBoolean("watch"), j.getInt("ttl"),
                j.getBoolean("timed"), j.getString("note"), data, data?.let { SshPurpose.read(it) },
                j.optString("script"), j.optString("rule"), j.optString("first"), j.optString("reason"),
            )
            require(j.getInt("v") == Protocol.VERSION) { "unknown version" }
            require(r.host == expectedHost) { "request is for a different PC" }
            require(r.kind in setOf("sudo", "second", "desktop", "unlock", "ssh", "ask", "otp", "test")) { "unknown request" }
            require(r.ttlSeconds in 1..300) { "bad lifetime" }
            return r
        }
    }
}
