package ru.opendeg.qrpass

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import ru.opendeg.qrpass.core.BleMarkInfo
import ru.opendeg.qrpass.core.DeviceTelemetry
import ru.opendeg.qrpass.core.PassStatus
import ru.opendeg.qrpass.core.QrPayloadCrypto
import ru.opendeg.qrpass.core.QrPayloadEnvelope

class QrPayloadCryptoTest {

    private fun sampleTelemetry(): DeviceTelemetry = DeviceTelemetry(
        airplaneModeOn = true,
        deviceTimeEpochMs = 1765980000123L,
        deviceTimeIso = "2026-12-17T18:00:00.123+0400",
        elapsedRealtimeMs = 452100L,
        uptimeMs = 310200L,
        timezoneId = "Europe/Samara",
        utcOffsetMinutes = 240,
        bootCount = 12,
        wifiEnabled = false,
        wifiConnected = false,
        wifiSsidHash = "a1b2c3d4e5f6",
        wifiBssidHash = "112233445566",
        wifiRssi = -127,
        wifiLinkSpeedMbps = -1,
        wifiFreqMhz = -1,
        bluetoothEnabled = true,
        bluetoothNameHash = "998877665544",
        bluetoothScanMode = 21,
        internetConnected = false,
        internetValidated = false,
        transportTypes = listOf("NONE"),
        isMetered = false,
        vpnActive = false,
        nfcEnabled = true,
        locationEnabled = true,
        developerOptionsEnabled = false,
        adbEnabled = false,
        batteryLevelPct = 87,
        batteryCharging = false,
        chargeSource = "NONE",
        batteryTempTenthsC = 294,
        batteryVoltageMv = 4120,
        powerSaveMode = false,
        screenWidthPx = 1080,
        screenHeightPx = 2400,
        densityDpi = 420,
        screenBrightness = 140,
        screenRotation = 0,
        audioRingerMode = "VIBRATE",
        locale = "ru-RU",
        manufacturer = "Google",
        brand = "google",
        model = "Pixel 8",
        device = "shiba",
        hardware = "shiba",
        board = "shiba",
        sdkInt = 34,
        securityPatch = "2026-11-05",
        supportedAbis = "arm64-v8a",
        totalRamBytes = 8L * 1024 * 1024 * 1024,
        availRamBytes = 3L * 1024 * 1024 * 1024,
        freeStorageBytes = 42L * 1024 * 1024 * 1024,
        totalStorageBytes = 128L * 1024 * 1024 * 1024,
        sensorsCount = 24,
        sensorsDigest = "deadbeefcafebabe",
        lightLux = 215.5f,
        magneticFieldUt = 44.2f,
        deviceInstallHash = "0123456789abcdef01234567",
        telemetryDigest = "fedcba9876543210fedcba98"
    )

    @Test
    fun encryptAndDecryptRoundtripPreservesIdentityAndTelemetry() {
        val envelope = QrPayloadEnvelope(
            version = 1,
            status = PassStatus.REJECTED,
            firstName = "Иван",
            lastName = "Петров",
            sessionTokenHex = "0102030405060708",
            codeCounter = 4L,
            nonceHex = "aabbccddeeff00112233445566778899",
            issuedAtEpochMs = 1765980000123L,
            bleMark = BleMarkInfo(
                markIdHex = "cafebabe",
                markedAtEpochMs = 1765979990000L,
                rssi = -54,
                rawPacketHex = "45515231010102030405060708cafebabe6942a010",
                sourceDescription = "BLE-метка сканера"
            ),
            telemetry = sampleTelemetry()
        )

        val encrypted = QrPayloadCrypto.encryptEnvelope(envelope)
        assertTrue(encrypted.startsWith(QrPayloadCrypto.PREFIX))

        val decrypted = QrPayloadCrypto.decryptEnvelope(encrypted)
        assertTrue(decrypted.isSuccess)
        assertEquals(envelope, decrypted.getOrThrow())
    }

    @Test
    fun encryptingSameEnvelopeProducesUniqueCiphertexts() {
        val envelope = QrPayloadEnvelope(
            status = PassStatus.VALID,
            firstName = "Анна",
            lastName = "Смирнова",
            sessionTokenHex = "1122334455667788",
            codeCounter = 1L,
            nonceHex = "00112233445566778899aabbccddeeff",
            issuedAtEpochMs = 1765980000000L,
            telemetry = sampleTelemetry()
        )

        val qr1 = QrPayloadCrypto.encryptEnvelope(envelope)
        val qr2 = QrPayloadCrypto.encryptEnvelope(envelope)
        assertNotEquals(qr1, qr2)
    }

    @Test
    fun tamperedCiphertextFailsGcmAuthentication() {
        val envelope = QrPayloadEnvelope(
            status = PassStatus.VALID,
            firstName = "Олег",
            lastName = "Волков",
            sessionTokenHex = "abcdef0123456789",
            codeCounter = 2L,
            nonceHex = "ffeeddccbbaa99887766554433221100",
            issuedAtEpochMs = 1765980000000L,
            telemetry = sampleTelemetry()
        )
        val encrypted = QrPayloadCrypto.encryptEnvelope(envelope)
        val lastChar = encrypted.last()
        val flipped = if (lastChar == 'A') 'B' else 'A'
        val tampered = encrypted.dropLast(1) + flipped

        val result = QrPayloadCrypto.decryptEnvelope(tampered)
        assertTrue(result.isFailure)
    }
}
