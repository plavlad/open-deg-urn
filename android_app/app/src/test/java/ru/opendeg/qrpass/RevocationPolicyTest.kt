package ru.opendeg.qrpass

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import ru.opendeg.qrpass.core.BleMarkInfo
import ru.opendeg.qrpass.core.RevocationPolicy

class RevocationPolicyTest {

    private val sampleMark = BleMarkInfo(
        markIdHex = "cafebabe",
        markedAtEpochMs = 1765980000000L,
        rssi = -52,
        rawPacketHex = "45515231",
        sourceDescription = "BLE-метка сканера"
    )

    @Test
    fun offlineMarkRemainsRejectedUntilInternetAppears() {
        val initial = RevocationPolicy.initialSnapshot { "1111222233334444" }
        assertFalse(initial.isRejected)

        val marked = RevocationPolicy.onBleMarkReceived(initial, sampleMark, isCurrentlyOnline = false)
        assertTrue(marked.isRejected)
        assertEquals(sampleMark, marked.bleMark)

        // Still offline -> stays rejected
        val stillOffline = RevocationPolicy.onConnectivityChanged(marked, isCurrentlyOnline = false)
        assertTrue(stillOffline.isRejected)
        assertEquals("1111222233334444", stillOffline.sessionTokenHex)

        // Connected to internet -> reset and rotate session token
        val backOnline = RevocationPolicy.onConnectivityChanged(stillOffline, isCurrentlyOnline = true) {
            "aaaabbbbccccdddd"
        }
        assertFalse(backOnline.isRejected)
        assertNull(backOnline.bleMark)
        assertNotEquals(initial.sessionTokenHex, backOnline.sessionTokenHex)
        assertEquals("aaaabbbbccccdddd", backOnline.sessionTokenHex)
    }

    @Test
    fun markReceivedWhileOnlineRequiresOfflineThenOnlineCycleToReset() {
        val initial = RevocationPolicy.initialSnapshot { "1111222233334444" }
        val markedOnline = RevocationPolicy.onBleMarkReceived(initial, sampleMark, isCurrentlyOnline = true)
        assertTrue(markedOnline.isRejected)

        // Immediate online tick must NOT wipe the mark right away
        val immediateTick = RevocationPolicy.onConnectivityChanged(markedOnline, isCurrentlyOnline = true)
        assertTrue(immediateTick.isRejected)

        // Goes offline, then back online -> clears
        val wentOffline = RevocationPolicy.onConnectivityChanged(immediateTick, isCurrentlyOnline = false)
        assertTrue(wentOffline.isRejected)

        val reconnected = RevocationPolicy.onConnectivityChanged(wentOffline, isCurrentlyOnline = true) {
            "9999000011112222"
        }
        assertFalse(reconnected.isRejected)
        assertEquals("9999000011112222", reconnected.sessionTokenHex)
    }
}
