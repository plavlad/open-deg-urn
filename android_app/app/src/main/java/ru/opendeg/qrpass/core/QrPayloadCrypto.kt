package ru.opendeg.qrpass.core

import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.zip.Deflater
import java.util.zip.Inflater
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Offline AEAD cryptography (Deflate + AES-256-GCM) for QR payloads.
 * Each generated QR gets a fresh 96-bit SecureRandom IV and unique device telemetry/nonce,
 * guaranteeing every QR ciphertext is completely unique and tamper-evident without any server.
 */
object QrPayloadCrypto {
    const val PREFIX = "EQR1:"
    private const val GCM_IV_BYTES = 12
    private const val GCM_TAG_BITS = 128
    private val AAD = "EQR1-LOCAL-PASS-V1".toByteArray(StandardCharsets.UTF_8)

    private val PROTOCOL_IKM = "open-deg-urn::local-qr-pass::2026::master-v1"
        .toByteArray(StandardCharsets.UTF_8)
    private val PROTOCOL_SALT = "EQR1-HKDF-SALT".toByteArray(StandardCharsets.UTF_8)
    private val PROTOCOL_INFO = "AES-256-GCM-QR-KEY".toByteArray(StandardCharsets.UTF_8)

    private val secureRandom = SecureRandom()

    val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
    }

    private val aesKeySpec: SecretKeySpec by lazy {
        SecretKeySpec(deriveHkdfSha256(PROTOCOL_IKM, PROTOCOL_SALT, PROTOCOL_INFO, 32), "AES")
    }

    fun encryptEnvelope(envelope: QrPayloadEnvelope): String {
        val rawJson = json.encodeToString(envelope).toByteArray(StandardCharsets.UTF_8)
        val compressed = deflate(rawJson)

        val iv = ByteArray(GCM_IV_BYTES)
        secureRandom.nextBytes(iv)

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, aesKeySpec, GCMParameterSpec(GCM_TAG_BITS, iv))
        cipher.updateAAD(AAD)
        val cipherBytes = cipher.doFinal(compressed)

        val combined = ByteArray(iv.size + cipherBytes.size)
        System.arraycopy(iv, 0, combined, 0, iv.size)
        System.arraycopy(cipherBytes, 0, combined, iv.size, cipherBytes.size)

        val encoded = Base64.getUrlEncoder().withoutPadding().encodeToString(combined)
        return PREFIX + encoded
    }

    fun decryptEnvelope(qrText: String): Result<QrPayloadEnvelope> = runCatching {
        require(qrText.startsWith(PREFIX)) { "Неверный префикс QR-кода (ожидается $PREFIX)" }
        val b64 = qrText.removePrefix(PREFIX).trim()
        val combined = Base64.getUrlDecoder().decode(b64)
        require(combined.size > GCM_IV_BYTES + 16) { "Повреждённый или усечённый шифротекст" }

        val iv = combined.copyOfRange(0, GCM_IV_BYTES)
        val cipherBytes = combined.copyOfRange(GCM_IV_BYTES, combined.size)

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, aesKeySpec, GCMParameterSpec(GCM_TAG_BITS, iv))
        cipher.updateAAD(AAD)
        val compressed = cipher.doFinal(cipherBytes)

        val rawJson = inflate(compressed).toString(StandardCharsets.UTF_8)
        json.decodeFromString<QrPayloadEnvelope>(rawJson)
    }

    fun randomBytesHex(numBytes: Int): String {
        val bytes = ByteArray(numBytes)
        secureRandom.nextBytes(bytes)
        return bytes.toHex()
    }

    fun sha256Hex(input: String): String {
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(input.toByteArray(StandardCharsets.UTF_8))
        return digest.toHex()
    }

    fun hashPin(firstName: String, lastName: String, pin: String): String {
        val normalized = "${firstName.trim().lowercase()}|${lastName.trim().lowercase()}|$pin"
        return sha256Hex("EQR1-PIN::$normalized")
    }

    private fun deriveHkdfSha256(
        ikm: ByteArray,
        salt: ByteArray,
        info: ByteArray,
        length: Int
    ): ByteArray {
        val prkMac = Mac.getInstance("HmacSHA256")
        prkMac.init(SecretKeySpec(salt, "HmacSHA256"))
        val prk = prkMac.doFinal(ikm)

        val okm = ByteArray(length)
        var t = ByteArray(0)
        var offset = 0
        var counter = 1
        while (offset < length) {
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(prk, "HmacSHA256"))
            mac.update(t)
            mac.update(info)
            mac.update(counter.toByte())
            t = mac.doFinal()
            val copyLen = minOf(t.size, length - offset)
            System.arraycopy(t, 0, okm, offset, copyLen)
            offset += copyLen
            counter++
        }
        return okm
    }

    private fun deflate(data: ByteArray): ByteArray {
        val deflater = Deflater(Deflater.BEST_COMPRESSION)
        deflater.setInput(data)
        deflater.finish()
        val out = ByteArrayOutputStream(data.size)
        val buf = ByteArray(1024)
        while (!deflater.finished()) {
            val count = deflater.deflate(buf)
            out.write(buf, 0, count)
        }
        deflater.end()
        return out.toByteArray()
    }

    private fun inflate(data: ByteArray): ByteArray {
        val inflater = Inflater()
        inflater.setInput(data)
        val out = ByteArrayOutputStream(data.size * 2)
        val buf = ByteArray(1024)
        while (!inflater.finished()) {
            val count = inflater.inflate(buf)
            if (count == 0 && inflater.needsInput()) break
            out.write(buf, 0, count)
        }
        inflater.end()
        return out.toByteArray()
    }
}

fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }

fun String.hexToBytes(): ByteArray {
    val clean = trim()
    require(clean.length % 2 == 0) { "Odd hex length" }
    return ByteArray(clean.length / 2) { i ->
        clean.substring(i * 2, i * 2 + 2).toInt(16).toByte()
    }
}
