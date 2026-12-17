package ru.opendeg.qrpass.core

import kotlinx.serialization.Serializable

@Serializable
enum class PassStatus {
    VALID,
    REJECTED
}

@Serializable
data class UserProfile(
    val firstName: String,
    val lastName: String,
    val pinHashHex: String,
    val createdAtEpochMs: Long
) {
    val fullName: String
        get() = "$firstName $lastName".trim()
}

@Serializable
data class BleMarkInfo(
    val markIdHex: String,
    val markedAtEpochMs: Long,
    val rssi: Int,
    val rawPacketHex: String,
    val sourceDescription: String
)

@Serializable
data class DeviceTelemetry(
    val airplaneModeOn: Boolean,
    val deviceTimeEpochMs: Long,
    val deviceTimeIso: String,
    val elapsedRealtimeMs: Long,
    val uptimeMs: Long,
    val timezoneId: String,
    val utcOffsetMinutes: Int,
    val bootCount: Int,
    val wifiEnabled: Boolean,
    val wifiConnected: Boolean,
    val wifiSsidHash: String,
    val wifiBssidHash: String,
    val wifiRssi: Int,
    val wifiLinkSpeedMbps: Int,
    val wifiFreqMhz: Int,
    val bluetoothEnabled: Boolean,
    val bluetoothNameHash: String,
    val bluetoothScanMode: Int,
    val internetConnected: Boolean,
    val internetValidated: Boolean,
    val transportTypes: List<String>,
    val isMetered: Boolean,
    val vpnActive: Boolean,
    val nfcEnabled: Boolean,
    val locationEnabled: Boolean,
    val developerOptionsEnabled: Boolean,
    val adbEnabled: Boolean,
    val batteryLevelPct: Int,
    val batteryCharging: Boolean,
    val chargeSource: String,
    val batteryTempTenthsC: Int,
    val batteryVoltageMv: Int,
    val powerSaveMode: Boolean,
    val screenWidthPx: Int,
    val screenHeightPx: Int,
    val densityDpi: Int,
    val screenBrightness: Int,
    val screenRotation: Int,
    val audioRingerMode: String,
    val locale: String,
    val manufacturer: String,
    val brand: String,
    val model: String,
    val device: String,
    val hardware: String,
    val board: String,
    val sdkInt: Int,
    val securityPatch: String,
    val supportedAbis: String,
    val totalRamBytes: Long,
    val availRamBytes: Long,
    val freeStorageBytes: Long,
    val totalStorageBytes: Long,
    val sensorsCount: Int,
    val sensorsDigest: String,
    val lightLux: Float? = null,
    val magneticFieldUt: Float? = null,
    val deviceInstallHash: String,
    val telemetryDigest: String
)

@Serializable
data class QrPayloadEnvelope(
    val version: Int = 1,
    val status: PassStatus,
    val firstName: String,
    val lastName: String,
    val sessionTokenHex: String,
    val codeCounter: Long,
    val nonceHex: String,
    val issuedAtEpochMs: Long,
    val bleMark: BleMarkInfo? = null,
    val telemetry: DeviceTelemetry
)

@Serializable
data class PassStateSnapshot(
    val sessionTokenHex: String,
    val isRejected: Boolean = false,
    val bleMark: BleMarkInfo? = null,
    val wasOnlineAtMark: Boolean = false,
    val sawOfflineSinceMark: Boolean = false,
    val codeCounter: Long = 0L,
    val recentLog: List<String> = emptyList()
)
