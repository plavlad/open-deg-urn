package ru.opendeg.qrpass.platform

import android.annotation.SuppressLint
import android.app.ActivityManager
import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.hardware.Sensor
import android.hardware.SensorEvent
import android.hardware.SensorEventListener
import android.hardware.SensorManager
import android.location.LocationManager
import android.media.AudioManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.wifi.WifiManager
import android.nfc.NfcAdapter
import android.os.BatteryManager
import android.os.Build
import android.os.Environment
import android.os.PowerManager
import android.os.StatFs
import android.os.SystemClock
import android.provider.Settings
import android.view.WindowManager
import ru.opendeg.qrpass.core.DeviceTelemetry
import ru.opendeg.qrpass.core.QrPayloadCrypto
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import kotlin.math.sqrt

/**
 * Collects rich local device telemetry without network calls:
 * airplane mode, device time, Wi-Fi state/RSSI/hashed SSID, Bluetooth state,
 * battery telemetry, screen/display metrics, hardware/build info, memory/storage,
 * sensors digest + live ambient light/magnetic field readings.
 */
class DeviceTelemetryCollector(
    private val context: Context,
    private val store: SecureLocalStore
) {
    private val sensorManager = context.getSystemService(Context.SENSOR_SERVICE) as? SensorManager

    @Volatile
    private var lastLightLux: Float? = null

    @Volatile
    private var lastMagneticUt: Float? = null

    private var sensorsRegistered = false

    private val sensorListener = object : SensorEventListener {
        override fun onSensorChanged(event: SensorEvent) {
            when (event.sensor.type) {
                Sensor.TYPE_LIGHT -> lastLightLux = event.values.firstOrNull()
                Sensor.TYPE_MAGNETIC_FIELD -> {
                    if (event.values.size >= 3) {
                        val x = event.values[0]
                        val y = event.values[1]
                        val z = event.values[2]
                        lastMagneticUt = sqrt(x * x + y * y + z * z)
                    }
                }
            }
        }

        override fun onAccuracyChanged(sensor: Sensor?, accuracy: Int) = Unit
    }

    fun startSensorWarmup() {
        if (sensorsRegistered || sensorManager == null) return
        sensorManager.getDefaultSensor(Sensor.TYPE_LIGHT)?.let {
            sensorManager.registerListener(sensorListener, it, SensorManager.SENSOR_DELAY_NORMAL)
        }
        sensorManager.getDefaultSensor(Sensor.TYPE_MAGNETIC_FIELD)?.let {
            sensorManager.registerListener(sensorListener, it, SensorManager.SENSOR_DELAY_NORMAL)
        }
        sensorsRegistered = true
    }

    fun stopSensorWarmup() {
        if (!sensorsRegistered) return
        sensorManager?.unregisterListener(sensorListener)
        sensorsRegistered = false
    }

    @SuppressLint("HardwareIds", "MissingPermission")
    fun collect(): DeviceTelemetry {
        val cr = context.contentResolver
        val nowMs = System.currentTimeMillis()
        val tz = TimeZone.getDefault()
        val isoFormatter = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSSZ", Locale.US).apply {
            timeZone = tz
        }

        val airplaneModeOn = Settings.Global.getInt(cr, Settings.Global.AIRPLANE_MODE_ON, 0) != 0
        val bootCount = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            runCatching { Settings.Global.getInt(cr, Settings.Global.BOOT_COUNT, -1) }.getOrDefault(-1)
        } else -1

        val devMode = Settings.Global.getInt(cr, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) != 0
        val adbEnabled = Settings.Global.getInt(cr, Settings.Global.ADB_ENABLED, 0) != 0

        // Wi-Fi
        val wifiMgr = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
        val wifiEnabled = runCatching { wifiMgr?.isWifiEnabled == true }.getOrDefault(false)
        @Suppress("DEPRECATION")
        val wifiInfo = runCatching { wifiMgr?.connectionInfo }.getOrNull()
        val rawSsid = wifiInfo?.ssid?.takeIf { it != "<unknown ssid>" } ?: "unknown"
        val rawBssid = wifiInfo?.bssid ?: "02:00:00:00:00:00"
        val wifiRssi = wifiInfo?.rssi ?: -127
        val wifiLinkSpeed = wifiInfo?.linkSpeed ?: -1
        val wifiFreq = wifiInfo?.frequency ?: -1

        // Network & Internet
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        val activeNet = cm?.activeNetwork
        val caps = cm?.getNetworkCapabilities(activeNet)
        val internetConnected = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) == true
        val internetValidated = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true
        val wifiConnected = caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true
        val vpnActive = caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        val isMetered = cm?.isActiveNetworkMetered == true
        val transports = buildList {
            if (caps != null) {
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) add("WIFI")
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) add("CELLULAR")
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) add("ETHERNET")
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_BLUETOOTH)) add("BLUETOOTH")
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) add("VPN")
            }
            if (isEmpty()) add("NONE")
        }

        // Bluetooth
        val btMgr = context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
        val btAdapter = btMgr?.adapter
        val btEnabled = runCatching { btAdapter?.isEnabled == true }.getOrDefault(false)
        val btName = runCatching { btAdapter?.name ?: "unavailable" }.getOrDefault("restricted")
        val btScanMode = runCatching { btAdapter?.scanMode ?: -1 }.getOrDefault(-1)

        // NFC & Location
        val nfcEnabled = runCatching {
            NfcAdapter.getDefaultAdapter(context)?.isEnabled == true
        }.getOrDefault(false)
        val locMgr = context.getSystemService(Context.LOCATION_SERVICE) as? LocationManager
        val locationEnabled = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            runCatching { locMgr?.isLocationEnabled == true }.getOrDefault(false)
        } else {
            runCatching {
                locMgr?.isProviderEnabled(LocationManager.GPS_PROVIDER) == true ||
                    locMgr?.isProviderEnabled(LocationManager.NETWORK_PROVIDER) == true
            }.getOrDefault(false)
        }

        // Battery & Power
        val batteryIntent = context.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        val level = batteryIntent?.getIntExtra(BatteryManager.EXTRA_LEVEL, -1) ?: -1
        val scale = batteryIntent?.getIntExtra(BatteryManager.EXTRA_SCALE, 100)?.coerceAtLeast(1) ?: 100
        val batteryPct = if (level >= 0) (level * 100) / scale else -1
        val status = batteryIntent?.getIntExtra(BatteryManager.EXTRA_STATUS, -1) ?: -1
        val charging = status == BatteryManager.BATTERY_STATUS_CHARGING ||
            status == BatteryManager.BATTERY_STATUS_FULL
        val plugged = batteryIntent?.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0) ?: 0
        val chargeSource = when (plugged) {
            BatteryManager.BATTERY_PLUGGED_AC -> "AC"
            BatteryManager.BATTERY_PLUGGED_USB -> "USB"
            BatteryManager.BATTERY_PLUGGED_WIRELESS -> "WIRELESS"
            else -> "NONE"
        }
        val batteryTemp = batteryIntent?.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, -1) ?: -1
        val batteryVolt = batteryIntent?.getIntExtra(BatteryManager.EXTRA_VOLTAGE, -1) ?: -1
        val powerMgr = context.getSystemService(Context.POWER_SERVICE) as? PowerManager
        val powerSaveMode = runCatching { powerMgr?.isPowerSaveMode == true }.getOrDefault(false)

        // Display & Audio
        val dm = context.resources.displayMetrics
        val brightness = runCatching {
            Settings.System.getInt(cr, Settings.System.SCREEN_BRIGHTNESS, -1)
        }.getOrDefault(-1)
        val wm = context.getSystemService(Context.WINDOW_SERVICE) as? WindowManager
        @Suppress("DEPRECATION")
        val rotation = runCatching { wm?.defaultDisplay?.rotation ?: -1 }.getOrDefault(-1)
        val audioMgr = context.getSystemService(Context.AUDIO_SERVICE) as? AudioManager
        val ringerMode = when (audioMgr?.ringerMode) {
            AudioManager.RINGER_MODE_SILENT -> "SILENT"
            AudioManager.RINGER_MODE_VIBRATE -> "VIBRATE"
            AudioManager.RINGER_MODE_NORMAL -> "NORMAL"
            else -> "UNKNOWN"
        }

        // Memory & Storage
        val actMgr = context.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
        val memInfo = ActivityManager.MemoryInfo()
        actMgr?.getMemoryInfo(memInfo)
        val statFs = StatFs(Environment.getDataDirectory().path)
        val freeStorage = statFs.availableBytes
        val totalStorage = statFs.totalBytes

        // Sensors list digest
        val sensors = sensorManager?.getSensorList(Sensor.TYPE_ALL).orEmpty()
        val sensorsJoined = sensors.joinToString("|") { "${it.type}:${it.name}:${it.vendor}" }
        val sensorsDigest = QrPayloadCrypto.sha256Hex(sensorsJoined).take(16)

        // Device identity hash (salted)
        val androidId = Settings.Secure.getString(cr, Settings.Secure.ANDROID_ID) ?: "unknown"
        val installSalt = store.getOrCreateInstallSalt()
        val deviceInstallHash = QrPayloadCrypto.sha256Hex("$androidId:$installSalt").take(24)

        val wifiSsidHash = QrPayloadCrypto.sha256Hex("ssid:$rawSsid:$installSalt").take(12)
        val wifiBssidHash = QrPayloadCrypto.sha256Hex("bssid:$rawBssid:$installSalt").take(12)
        val btNameHash = QrPayloadCrypto.sha256Hex("bt:$btName:$installSalt").take(12)

        val secPatch = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) Build.VERSION.SECURITY_PATCH else "legacy"
        val abis = Build.SUPPORTED_ABIS.joinToString(",")

        val canonicalForDigest = listOf(
            airplaneModeOn, nowMs, SystemClock.elapsedRealtime(), tz.id, bootCount,
            wifiEnabled, wifiConnected, wifiSsidHash, wifiBssidHash, wifiRssi,
            btEnabled, btNameHash, btScanMode, internetConnected, internetValidated,
            transports.joinToString(","), nfcEnabled, locationEnabled, batteryPct,
            charging, batteryTemp, batteryVolt, brightness, rotation,
            Build.MANUFACTURER, Build.MODEL, Build.HARDWARE, Build.VERSION.SDK_INT,
            memInfo.availMem, freeStorage, sensorsDigest, lastLightLux, lastMagneticUt,
            deviceInstallHash
        ).joinToString("|")

        val telemetryDigest = QrPayloadCrypto.sha256Hex(canonicalForDigest).take(24)

        return DeviceTelemetry(
            airplaneModeOn = airplaneModeOn,
            deviceTimeEpochMs = nowMs,
            deviceTimeIso = isoFormatter.format(Date(nowMs)),
            elapsedRealtimeMs = SystemClock.elapsedRealtime(),
            uptimeMs = SystemClock.uptimeMillis(),
            timezoneId = tz.id,
            utcOffsetMinutes = tz.getOffset(nowMs) / 60_000,
            bootCount = bootCount,
            wifiEnabled = wifiEnabled,
            wifiConnected = wifiConnected,
            wifiSsidHash = wifiSsidHash,
            wifiBssidHash = wifiBssidHash,
            wifiRssi = wifiRssi,
            wifiLinkSpeedMbps = wifiLinkSpeed,
            wifiFreqMhz = wifiFreq,
            bluetoothEnabled = btEnabled,
            bluetoothNameHash = btNameHash,
            bluetoothScanMode = btScanMode,
            internetConnected = internetConnected,
            internetValidated = internetValidated,
            transportTypes = transports,
            isMetered = isMetered,
            vpnActive = vpnActive,
            nfcEnabled = nfcEnabled,
            locationEnabled = locationEnabled,
            developerOptionsEnabled = devMode,
            adbEnabled = adbEnabled,
            batteryLevelPct = batteryPct,
            batteryCharging = charging,
            chargeSource = chargeSource,
            batteryTempTenthsC = batteryTemp,
            batteryVoltageMv = batteryVolt,
            powerSaveMode = powerSaveMode,
            screenWidthPx = dm.widthPixels,
            screenHeightPx = dm.heightPixels,
            densityDpi = dm.densityDpi,
            screenBrightness = brightness,
            screenRotation = rotation,
            audioRingerMode = ringerMode,
            locale = Locale.getDefault().toLanguageTag(),
            manufacturer = Build.MANUFACTURER,
            brand = Build.BRAND,
            model = Build.MODEL,
            device = Build.DEVICE,
            hardware = Build.HARDWARE,
            board = Build.BOARD,
            sdkInt = Build.VERSION.SDK_INT,
            securityPatch = secPatch,
            supportedAbis = abis,
            totalRamBytes = memInfo.totalMem,
            availRamBytes = memInfo.availMem,
            freeStorageBytes = freeStorage,
            totalStorageBytes = totalStorage,
            sensorsCount = sensors.size,
            sensorsDigest = sensorsDigest,
            lightLux = lastLightLux,
            magneticFieldUt = lastMagneticUt,
            deviceInstallHash = deviceInstallHash,
            telemetryDigest = telemetryDigest
        )
    }
}
