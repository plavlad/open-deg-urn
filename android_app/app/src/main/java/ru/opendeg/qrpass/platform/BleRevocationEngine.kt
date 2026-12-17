package ru.opendeg.qrpass.platform

import android.Manifest
import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothManager
import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertiseSettings
import android.bluetooth.le.BluetoothLeAdvertiser
import android.bluetooth.le.BluetoothLeScanner
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import androidx.core.content.ContextCompat
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import ru.opendeg.qrpass.core.BleBeaconProtocol
import ru.opendeg.qrpass.core.BleMarkInfo
import ru.opendeg.qrpass.core.QrPayloadCrypto
import ru.opendeg.qrpass.core.toHex

data class BeaconBroadcastState(
    val isAdvertising: Boolean = false,
    val targetSessionTokenHex: String? = null,
    val markIdHex: String? = null,
    val remainingSeconds: Int = 0,
    val statusMessage: String = "BLE-метка неактивна",
    val isSupported: Boolean = true
)

data class BleListenerState(
    val isListening: Boolean = false,
    val lastError: String? = null
)

class BleRevocationEngine(private val context: Context) {
    private val btManager = context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
    private val btAdapter: BluetoothAdapter? get() = btManager?.adapter
    private val mainHandler = Handler(Looper.getMainLooper())

    private val _isBluetoothEnabled = MutableStateFlow(checkBluetoothEnabled())
    val isBluetoothEnabled: StateFlow<Boolean> = _isBluetoothEnabled.asStateFlow()

    private val _beaconState = MutableStateFlow(BeaconBroadcastState())
    val beaconState: StateFlow<BeaconBroadcastState> = _beaconState.asStateFlow()

    private val _listenerState = MutableStateFlow(BleListenerState())
    val listenerState: StateFlow<BleListenerState> = _listenerState.asStateFlow()

    private var activeScanner: BluetoothLeScanner? = null
    private var activeScanCallback: ScanCallback? = null
    private var activeAdvertiser: BluetoothLeAdvertiser? = null
    private var activeAdvertiseCallback: AdvertiseCallback? = null
    private var countdownRunnable: Runnable? = null
    private var receiverRegistered = false

    private val btStateReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent?.action == BluetoothAdapter.ACTION_STATE_CHANGED) {
                val enabled = checkBluetoothEnabled()
                _isBluetoothEnabled.value = enabled
                if (!enabled) {
                    stopListening()
                    stopBeacon()
                }
            }
        }
    }

    fun registerStateMonitor() {
        _isBluetoothEnabled.value = checkBluetoothEnabled()
        if (receiverRegistered) return
        receiverRegistered = true
        context.registerReceiver(btStateReceiver, IntentFilter(BluetoothAdapter.ACTION_STATE_CHANGED))
    }

    fun unregisterStateMonitor() {
        stopListening()
        stopBeacon()
        if (!receiverRegistered) return
        receiverRegistered = false
        runCatching { context.unregisterReceiver(btStateReceiver) }
    }

    fun refreshBluetoothState(): Boolean {
        val enabled = checkBluetoothEnabled()
        _isBluetoothEnabled.value = enabled
        return enabled
    }

    fun hasBlePresenterPermissions(): Boolean {
        return requiredPresenterPermissions().all { perm ->
            ContextCompat.checkSelfPermission(context, perm) == PackageManager.PERMISSION_GRANTED
        }
    }

    fun hasBleScannerPermissions(): Boolean {
        return requiredScannerPermissions().all { perm ->
            ContextCompat.checkSelfPermission(context, perm) == PackageManager.PERMISSION_GRANTED
        }
    }

    fun requiredPresenterPermissions(): List<String> {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            listOf(
                Manifest.permission.BLUETOOTH_SCAN,
                Manifest.permission.BLUETOOTH_CONNECT
            )
        } else {
            listOf(
                Manifest.permission.ACCESS_FINE_LOCATION
            )
        }
    }

    fun requiredScannerPermissions(): List<String> {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            listOf(
                Manifest.permission.CAMERA,
                Manifest.permission.BLUETOOTH_ADVERTISE,
                Manifest.permission.BLUETOOTH_SCAN,
                Manifest.permission.BLUETOOTH_CONNECT
            )
        } else {
            listOf(
                Manifest.permission.CAMERA,
                Manifest.permission.ACCESS_FINE_LOCATION
            )
        }
    }

    @SuppressLint("MissingPermission")
    fun startListening(
        activeSessionTokenProvider: () -> String,
        onMarkDetected: (BleMarkInfo) -> Unit
    ) {
        if (!checkBluetoothEnabled() || !hasBlePresenterPermissions()) {
            _listenerState.value = BleListenerState(
                isListening = false,
                lastError = "Bluetooth выключен или нет разрешений BLE"
            )
            return
        }
        if (activeScanCallback != null) return

        val scanner = btAdapter?.bluetoothLeScanner
        if (scanner == null) {
            _listenerState.value = BleListenerState(
                isListening = false,
                lastError = "BLE-сканер недоступен на этом устройстве"
            )
            return
        }

        val callback = object : ScanCallback() {
            override fun onScanResult(callbackType: Int, result: ScanResult) {
                handleScanResult(result, activeSessionTokenProvider, onMarkDetected)
            }

            override fun onBatchScanResults(results: MutableList<ScanResult>) {
                results.forEach { handleScanResult(it, activeSessionTokenProvider, onMarkDetected) }
            }

            override fun onScanFailed(errorCode: Int) {
                _listenerState.value = BleListenerState(
                    isListening = false,
                    lastError = "Ошибка BLE-сканера: код $errorCode"
                )
            }
        }

        val settings = ScanSettings.Builder()
            .setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY)
            .build()

        runCatching {
            scanner.startScan(null, settings, callback)
            activeScanner = scanner
            activeScanCallback = callback
            _listenerState.value = BleListenerState(isListening = true, lastError = null)
        }.onFailure { err ->
            _listenerState.value = BleListenerState(
                isListening = false,
                lastError = "Не удалось запустить BLE-приёмник: ${err.message}"
            )
        }
    }

    @SuppressLint("MissingPermission")
    fun stopListening() {
        val cb = activeScanCallback ?: return
        runCatching { activeScanner?.stopScan(cb) }
        activeScanCallback = null
        activeScanner = null
        _listenerState.value = BleListenerState(isListening = false, lastError = null)
    }

    private fun handleScanResult(
        result: ScanResult,
        activeSessionTokenProvider: () -> String,
        onMarkDetected: (BleMarkInfo) -> Unit
    ) {
        val mfgBytes = result.scanRecord?.getManufacturerSpecificData(BleBeaconProtocol.MANUFACTURER_ID)
            ?: return
        val decoded = BleBeaconProtocol.decodeSignal(mfgBytes) ?: return
        val activeToken = activeSessionTokenProvider()
        if (!decoded.matchesSession(activeToken)) return

        val markInfo = BleMarkInfo(
            markIdHex = decoded.scannerMarkIdHex,
            markedAtEpochMs = System.currentTimeMillis(),
            rssi = result.rssi,
            rawPacketHex = mfgBytes.toHex(),
            sourceDescription = if (decoded.isBroadcast) {
                "BLE-метка (общий сигнал)"
            } else {
                "BLE-метка сканера (сессия ${decoded.sessionTokenHex.take(8)}…)"
            }
        )
        mainHandler.post { onMarkDetected(markInfo) }
    }

    @SuppressLint("MissingPermission")
    fun startBeacon(targetSessionTokenHex: String, durationSeconds: Int = 30) {
        stopBeacon()

        if (!checkBluetoothEnabled()) {
            _beaconState.value = BeaconBroadcastState(
                isAdvertising = false,
                statusMessage = "Невозможно подать BLE-метку: Bluetooth выключен"
            )
            return
        }

        if (!hasBleScannerPermissions()) {
            _beaconState.value = BeaconBroadcastState(
                isAdvertising = false,
                statusMessage = "Нет разрешений Bluetooth для подачи BLE-метки"
            )
            return
        }

        val adapter = btAdapter
        val advertiser = adapter?.bluetoothLeAdvertiser
        if (adapter == null || !adapter.isMultipleAdvertisementSupported || advertiser == null) {
            _beaconState.value = BeaconBroadcastState(
                isAdvertising = false,
                isSupported = false,
                targetSessionTokenHex = targetSessionTokenHex,
                statusMessage = "Аппаратная BLE-реклама не поддерживается этим устройством"
            )
            return
        }

        val markIdHex = QrPayloadCrypto.randomBytesHex(4)
        val payload = BleBeaconProtocol.encodeRejectSignal(
            sessionTokenHex = targetSessionTokenHex,
            scannerMarkIdHex = markIdHex,
            timestampEpochMs = System.currentTimeMillis()
        )

        val settings = AdvertiseSettings.Builder()
            .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_LOW_LATENCY)
            .setTxPowerLevel(AdvertiseSettings.ADVERTISE_TX_POWER_HIGH)
            .setConnectable(false)
            .setTimeout(durationSeconds * 1000)
            .build()

        val data = AdvertiseData.Builder()
            .setIncludeDeviceName(false)
            .setIncludeTxPowerLevel(false)
            .addManufacturerData(BleBeaconProtocol.MANUFACTURER_ID, payload)
            .build()

        val cb = object : AdvertiseCallback() {
            override fun onStartSuccess(settingsInEffect: AdvertiseSettings?) {
                _beaconState.value = BeaconBroadcastState(
                    isAdvertising = true,
                    targetSessionTokenHex = targetSessionTokenHex,
                    markIdHex = markIdHex,
                    remainingSeconds = durationSeconds,
                    statusMessage = "BLE-метка $markIdHex передаётся для сессии ${targetSessionTokenHex.take(8)}…",
                    isSupported = true
                )
                startBeaconCountdown(durationSeconds)
            }

            override fun onStartFailure(errorCode: Int) {
                _beaconState.value = BeaconBroadcastState(
                    isAdvertising = false,
                    targetSessionTokenHex = targetSessionTokenHex,
                    statusMessage = "Ошибка запуска BLE-метки (код $errorCode)",
                    isSupported = true
                )
            }
        }

        runCatching {
            advertiser.startAdvertising(settings, data, cb)
            activeAdvertiser = advertiser
            activeAdvertiseCallback = cb
        }.onFailure { err ->
            _beaconState.value = BeaconBroadcastState(
                isAdvertising = false,
                statusMessage = "Сбой BLE Advertiser: ${err.message}"
            )
        }
    }

    @SuppressLint("MissingPermission")
    fun stopBeacon() {
        countdownRunnable?.let { mainHandler.removeCallbacks(it) }
        countdownRunnable = null
        val cb = activeAdvertiseCallback
        if (cb != null) {
            runCatching { activeAdvertiser?.stopAdvertising(cb) }
        }
        activeAdvertiseCallback = null
        activeAdvertiser = null
        if (_beaconState.value.isAdvertising) {
            _beaconState.value = BeaconBroadcastState(
                isAdvertising = false,
                statusMessage = "BLE-метка остановлена"
            )
        }
    }

    private fun startBeaconCountdown(totalSeconds: Int) {
        countdownRunnable?.let { mainHandler.removeCallbacks(it) }
        var remaining = totalSeconds
        val ticker = object : Runnable {
            override fun run() {
                remaining--
                if (remaining <= 0) {
                    stopBeacon()
                    _beaconState.value = BeaconBroadcastState(
                        isAdvertising = false,
                        statusMessage = "Цикл BLE-метки завершён"
                    )
                } else {
                    _beaconState.value = _beaconState.value.copy(remainingSeconds = remaining)
                    mainHandler.postDelayed(this, 1000L)
                }
            }
        }
        countdownRunnable = ticker
        mainHandler.postDelayed(ticker, 1000L)
    }

    private fun checkBluetoothEnabled(): Boolean {
        return runCatching { btAdapter?.isEnabled == true }.getOrDefault(false)
    }
}
