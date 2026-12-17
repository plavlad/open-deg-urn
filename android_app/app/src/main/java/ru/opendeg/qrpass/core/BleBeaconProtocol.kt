package ru.opendeg.qrpass.core

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets

/**
 * Compact 21-byte BLE Manufacturer Specific Data payload (fits within legacy 31-byte BLE adv limit):
 * - 4 bytes: Magic "EQR1"
 * - 1 byte : Command (0x01 = REJECT_AFTER_SCAN)
 * - 8 bytes: Target session token (or all zeros for universal broadcast BLE tag)
 * - 4 bytes: Scanner mark ID
 * - 4 bytes: Unix timestamp in seconds (uint32 big-endian)
 */
object BleBeaconProtocol {
    const val MANUFACTURER_ID = 0xFFFF
    const val CMD_REJECT_AFTER_SCAN: Byte = 0x01
    const val PAYLOAD_SIZE = 21
    const val SESSION_TOKEN_BYTES = 8
    const val BROADCAST_TOKEN_HEX = "0000000000000000"

    private val MAGIC = "EQR1".toByteArray(StandardCharsets.US_ASCII)

    data class DecodedSignal(
        val command: Byte,
        val sessionTokenHex: String,
        val scannerMarkIdHex: String,
        val timestampEpochMs: Long,
        val rawHex: String
    ) {
        val isBroadcast: Boolean
            get() = sessionTokenHex == BROADCAST_TOKEN_HEX

        fun matchesSession(activeSessionTokenHex: String): Boolean =
            isBroadcast || sessionTokenHex.equals(activeSessionTokenHex, ignoreCase = true)
    }

    fun encodeRejectSignal(
        sessionTokenHex: String,
        scannerMarkIdHex: String,
        timestampEpochMs: Long
    ): ByteArray {
        val tokenBytes = normalizeBytes(sessionTokenHex.hexToBytes(), SESSION_TOKEN_BYTES)
        val markBytes = normalizeBytes(scannerMarkIdHex.hexToBytes(), 4)
        val sec = (timestampEpochMs / 1000L).toInt()

        return ByteBuffer.allocate(PAYLOAD_SIZE)
            .order(ByteOrder.BIG_ENDIAN)
            .put(MAGIC)
            .put(CMD_REJECT_AFTER_SCAN)
            .put(tokenBytes)
            .put(markBytes)
            .putInt(sec)
            .array()
    }

    fun decodeSignal(payload: ByteArray): DecodedSignal? {
        if (payload.size < PAYLOAD_SIZE) return null
        for (i in MAGIC.indices) {
            if (payload[i] != MAGIC[i]) return null
        }
        val buf = ByteBuffer.wrap(payload).order(ByteOrder.BIG_ENDIAN)
        buf.position(MAGIC.size)
        val cmd = buf.get()
        if (cmd != CMD_REJECT_AFTER_SCAN) return null

        val token = ByteArray(SESSION_TOKEN_BYTES)
        buf.get(token)
        val markId = ByteArray(4)
        buf.get(markId)
        val secUnsigned = buf.getInt().toLong() and 0xFFFF_FFFFL

        return DecodedSignal(
            command = cmd,
            sessionTokenHex = token.toHex(),
            scannerMarkIdHex = markId.toHex(),
            timestampEpochMs = secUnsigned * 1000L,
            rawHex = payload.copyOfRange(0, PAYLOAD_SIZE).toHex()
        )
    }

    private fun normalizeBytes(input: ByteArray, size: Int): ByteArray {
        if (input.size == size) return input
        val out = ByteArray(size)
        val copyLen = minOf(input.size, size)
        System.arraycopy(input, 0, out, 0, copyLen)
        return out
    }
}
