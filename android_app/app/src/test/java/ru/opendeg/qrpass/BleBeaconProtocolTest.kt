package ru.opendeg.qrpass

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import ru.opendeg.qrpass.core.BleBeaconProtocol

class BleBeaconProtocolTest {

    @Test
    fun encodeAndDecodeMatchesTargetSession() {
        val session = "0a1b2c3d4e5f6071"
        val markId = "deadbeef"
        val tsMs = 1765980000000L

        val bytes = BleBeaconProtocol.encodeRejectSignal(session, markId, tsMs)
        assertEquals(BleBeaconProtocol.PAYLOAD_SIZE, bytes.size)

        val decoded = BleBeaconProtocol.decodeSignal(bytes)
        assertNotNull(decoded)
        decoded!!
        assertEquals(session, decoded.sessionTokenHex)
        assertEquals(markId, decoded.scannerMarkIdHex)
        assertEquals(tsMs, decoded.timestampEpochMs)
        assertTrue(decoded.matchesSession(session))
        assertFalse(decoded.matchesSession("ffffffffffffffff"))
    }

    @Test
    fun broadcastTokenMatchesAnySession() {
        val bytes = BleBeaconProtocol.encodeRejectSignal(
            sessionTokenHex = BleBeaconProtocol.BROADCAST_TOKEN_HEX,
            scannerMarkIdHex = "12345678",
            timestampEpochMs = 1765980100000L
        )
        val decoded = BleBeaconProtocol.decodeSignal(bytes)!!
        assertTrue(decoded.isBroadcast)
        assertTrue(decoded.matchesSession("9988776655443322"))
    }

    @Test
    fun invalidMagicReturnsNull() {
        val garbage = ByteArray(21) { 0x42 }
        assertNull(BleBeaconProtocol.decodeSignal(garbage))
    }
}
