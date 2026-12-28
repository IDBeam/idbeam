// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Touhid Shaikh

package com.touhidshaikh.idbeam.core

import org.json.JSONArray
import org.json.JSONObject
import java.net.URLDecoder
import java.nio.ByteBuffer
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

/** One authenticator entry: time-based (RFC 6238) or counter-based (RFC 4226). */
class OtpAccount(
    val issuer: String,
    val name: String,
    val secret: ByteArray,
    val algorithm: String = "SHA1", // SHA1 | SHA256 | SHA512
    val digits: Int = 6,
    val period: Int = 30,
    val counter: Long? = null, // null for time-based codes
) {
    init {
        require(secret.isNotEmpty()) { "The secret is empty" }
        require(algorithm in setOf("SHA1", "SHA256", "SHA512")) { "Unsupported algorithm" }
        require(digits in 6..8) { "Unsupported number of digits" }
        require(period in 10..300) { "Unsupported time step" }
    }

    val label: String
        get() = when {
            issuer.isEmpty() -> name
            name.isEmpty() -> issuer
            else -> "$issuer ($name)"
        }

    fun code(unixSeconds: Long): String {
        val step = counter ?: Math.floorDiv(unixSeconds, period.toLong())
        val mac = Mac.getInstance("Hmac$algorithm")
        mac.init(SecretKeySpec(secret, "RAW"))
        val h = mac.doFinal(ByteBuffer.allocate(8).putLong(step).array())
        val at = h.last().toInt() and 0xf
        val n = ByteBuffer.wrap(h, at, 4).int and 0x7fffffff
        var mod = 1
        repeat(digits) { mod *= 10 }
        return (n % mod).toString().padStart(digits, '0')
    }

    fun secondsLeft(unixSeconds: Long): Int = (period - Math.floorMod(unixSeconds, period.toLong())).toInt()

    fun next() = OtpAccount(issuer, name, secret, algorithm, digits, period, counter?.plus(1))

    fun renamed(issuer: String, name: String) =
        OtpAccount(clean(issuer), clean(name), secret, algorithm, digits, period, counter)

    /** The secret is what makes an account, so a renamed one is still the same. */
    fun sameAs(o: OtpAccount) = secret.contentEquals(o.secret)

    fun toJson(): JSONObject = JSONObject().put("issuer", issuer).put("name", name)
        .put("secret", Base64.getEncoder().encodeToString(secret)).put("algorithm", algorithm)
        .put("digits", digits).put("period", period).also { if (counter != null) it.put("counter", counter) }

    companion object {
        fun fromJson(j: JSONObject) = OtpAccount(
            j.getString("issuer"), j.getString("name"), Base64.getDecoder().decode(j.getString("secret")),
            j.getString("algorithm"), j.getInt("digits"), j.getInt("period"),
            if (j.has("counter")) j.getLong("counter") else null,
        )

        /** For a secret typed by hand, as websites show it: spaces and lower case are fine. */
        fun manual(issuer: String, name: String, secret: String) =
            OtpAccount(clean(issuer), clean(name), Base32.decode(secret))

        /** Reads a QR code's text: one account, or several from Google Authenticator's export. */
        fun parse(text: String): List<OtpAccount> {
            val t = text.trim()
            return when {
                t.startsWith("otpauth://", ignoreCase = true) -> listOf(parseUri(t))
                t.startsWith("otpauth-migration://", ignoreCase = true) -> GoogleExport.parse(t)
                else -> throw IllegalArgumentException("This is not an authenticator code")
            }
        }

        private fun parseUri(uri: String): OtpAccount {
            val rest = uri.substring("otpauth://".length)
            val type = rest.substringBefore('/').lowercase()
            require(type == "totp" || type == "hotp") { "Unsupported code type" }
            val label = decode(rest.substringAfter('/', "").substringBefore('?').replace("+", "%2B"))
            val q = query(rest.substringAfter('?', ""))
            val issuer = q["issuer"] ?: if (':' in label) label.substringBefore(':') else ""
            val name = if (':' in label) label.substringAfter(':') else label
            return OtpAccount(
                clean(issuer), clean(name),
                Base32.decode(q["secret"] ?: throw IllegalArgumentException("The secret is missing")),
                (q["algorithm"] ?: "SHA1").uppercase().replace("-", ""),
                (q["digits"] ?: "6").toIntOrNull() ?: 0,
                (q["period"] ?: "30").toIntOrNull() ?: 0,
                if (type == "hotp") q["counter"]?.toLongOrNull() ?: throw IllegalArgumentException("The counter is missing") else null,
            )
        }

        internal fun query(q: String): Map<String, String> = q.split('&').filter { '=' in it }
            .associate { it.substringBefore('=').lowercase() to decode(it.substringAfter('=').replace("+", "%2B")) }

        private fun decode(s: String) = URLDecoder.decode(s, "UTF-8")
        internal fun clean(s: String) = s.filter { !it.isISOControl() }.trim().take(80)
    }
}

object Base32 {
    fun decode(text: String): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        var bits = 0
        var n = 0
        for (c in text.uppercase()) {
            if (c == ' ' || c == '-' || c == '=') continue
            val v = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c)
            require(v >= 0) { "The secret may only contain A-Z and 2-7" }
            bits = (bits shl 5) or v
            n += 5
            if (n >= 8) {
                n -= 8
                out.write(bits shr n and 0xff)
            }
        }
        require(out.size() > 0) { "The secret is too short" }
        return out.toByteArray()
    }
}

/** Google Authenticator's "Transfer accounts" QR code, a small protobuf message. */
private object GoogleExport {
    fun parse(uri: String): List<OtpAccount> {
        val data = OtpAccount.query(uri.substringAfter('?', ""))["data"]
            ?: throw IllegalArgumentException("The export is empty")
        val list = mutableListOf<OtpAccount>()
        fields(Base64.getDecoder().decode(data.replace(' ', '+'))) { id, _, bytes ->
            if (id == 1 && bytes != null) list += account(bytes)
        }
        require(list.isNotEmpty()) { "The export is empty" }
        return list
    }

    private fun account(b: ByteArray): OtpAccount {
        var secret = ByteArray(0)
        var name = ""
        var issuer = ""
        var algorithm = 1L
        var digits = 1L
        var type = 2L
        var counter = 0L
        fields(b) { id, n, bytes ->
            when (id) {
                1 -> secret = bytes ?: secret
                2 -> name = String(bytes ?: ByteArray(0))
                3 -> issuer = String(bytes ?: ByteArray(0))
                4 -> algorithm = n
                5 -> digits = n
                6 -> type = n
                7 -> counter = n
            }
        }
        return OtpAccount(
            OtpAccount.clean(issuer), OtpAccount.clean(name.substringAfter(':')), secret,
            when (algorithm) {
                0L, 1L -> "SHA1"
                2L -> "SHA256"
                3L -> "SHA512"
                else -> throw IllegalArgumentException("Unsupported algorithm")
            },
            if (digits == 2L) 8 else 6, 30, if (type == 1L) counter else null,
        )
    }

    private fun fields(b: ByteArray, f: (id: Int, number: Long, bytes: ByteArray?) -> Unit) {
        var i = 0
        fun varint(): Long {
            var v = 0L
            var shift = 0
            while (true) {
                require(i < b.size && shift < 64) { "The export is damaged" }
                val x = b[i++].toInt()
                v = v or ((x and 0x7f).toLong() shl shift)
                if (x and 0x80 == 0) return v
                shift += 7
            }
        }
        while (i < b.size) {
            val tag = varint()
            val id = (tag ushr 3).toInt()
            when ((tag and 7).toInt()) {
                0 -> f(id, varint(), null)
                2 -> {
                    val n = varint()
                    require(n in 0..(b.size - i).toLong()) { "The export is damaged" }
                    f(id, 0, b.copyOfRange(i, i + n.toInt()))
                    i += n.toInt()
                }
                else -> throw IllegalArgumentException("The export is damaged")
            }
        }
    }
}

/** A backup file that only its password can open: PBKDF2 and AES-256-GCM. */
object OtpBackup {
    private const val ROUNDS = 600_000

    fun seal(accounts: List<OtpAccount>, password: CharArray): String {
        require(password.size >= 10) { "Use at least 10 characters" }
        val random = SecureRandom()
        val salt = ByteArray(16).also { random.nextBytes(it) }
        val iv = ByteArray(12).also { random.nextBytes(it) }
        val list = JSONArray()
        accounts.forEach { list.put(it.toJson()) }
        val c = cipher(Cipher.ENCRYPT_MODE, password, salt, iv, ROUNDS)
        return JSONObject().put("format", "idbeam-codes-1").put("rounds", ROUNDS)
            .put("salt", Protocol.b64(salt)).put("iv", Protocol.b64(iv))
            .put("data", Protocol.b64(c.doFinal(list.toString().toByteArray()))).toString()
    }

    fun open(file: String, password: CharArray): List<OtpAccount> {
        val j = runCatching { JSONObject(file) }.getOrNull()
        require(j != null && j.optString("format") == "idbeam-codes-1") { "This is not an IDBeam backup" }
        val rounds = j.getInt("rounds")
        require(rounds in 100_000..5_000_000) { "The backup is damaged" }
        val d = Base64.getDecoder()
        val c = cipher(Cipher.DECRYPT_MODE, password, d.decode(j.getString("salt")), d.decode(j.getString("iv")), rounds)
        val plain = try {
            c.doFinal(d.decode(j.getString("data")))
        } catch (_: Exception) {
            throw IllegalArgumentException("Wrong password, or the file is damaged")
        }
        val list = JSONArray(String(plain))
        return (0 until list.length()).map { OtpAccount.fromJson(list.getJSONObject(it)) }
    }

    private fun cipher(mode: Int, password: CharArray, salt: ByteArray, iv: ByteArray, rounds: Int): Cipher {
        val key = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
            .generateSecret(PBEKeySpec(password, salt, rounds, 256)).encoded
        return Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
        }
    }
}
