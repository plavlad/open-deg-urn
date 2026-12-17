package ru.opendeg.qrpass.ui

import android.app.Application
import android.content.Context
import android.graphics.Bitmap
import android.os.Build
import android.os.VibrationEffect
import android.os.Vibrator
import android.os.VibratorManager
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import ru.opendeg.qrpass.core.BleMarkInfo
import ru.opendeg.qrpass.core.PassStateSnapshot
import ru.opendeg.qrpass.core.PassStatus
import ru.opendeg.qrpass.core.QrPayloadCrypto
import ru.opendeg.qrpass.core.QrPayloadEnvelope
import ru.opendeg.qrpass.core.RevocationPolicy
import ru.opendeg.qrpass.core.UserProfile
import ru.opendeg.qrpass.platform.BeaconBroadcastState
import ru.opendeg.qrpass.platform.BleListenerState
import ru.opendeg.qrpass.platform.BleRevocationEngine
import ru.opendeg.qrpass.platform.ConnectivityMonitor
import ru.opendeg.qrpass.platform.DeviceTelemetryCollector
import ru.opendeg.qrpass.platform.NetworkStatus
import ru.opendeg.qrpass.platform.QrBitmapGenerator
import ru.opendeg.qrpass.platform.SecureLocalStore
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

enum class AppScreen {
    AUTH,
    HOME,
    SHOW_QR,
    SCAN_QR
}

data class GeneratedQrUi(
    val qrRawText: String,
    val bitmap: Bitmap,
    val envelope: QrPayloadEnvelope,
    val generatedAtLabel: String
)

sealed interface ScanOutcomeUi {
    data object Idle : ScanOutcomeUi
    data class Accepted(val envelope: QrPayloadEnvelope) : ScanOutcomeUi
    data class Rejected(val envelope: QrPayloadEnvelope, val reason: String) : ScanOutcomeUi
    data class Invalid(val errorMessage: String) : ScanOutcomeUi
}

data class MainUiState(
    val screen: AppScreen = AppScreen.AUTH,
    val savedProfile: UserProfile? = null,
    val isLoggedIn: Boolean = false,
    val passState: PassStateSnapshot = RevocationPolicy.initialSnapshot(),
    val networkStatus: NetworkStatus = NetworkStatus(),
    val isBluetoothEnabled: Boolean = false,
    val beaconState: BeaconBroadcastState = BeaconBroadcastState(),
    val listenerState: BleListenerState = BleListenerState(),
    val generatedQr: GeneratedQrUi? = null,
    val isGeneratingQr: Boolean = false,
    val scanOutcome: ScanOutcomeUi = ScanOutcomeUi.Idle,
    val authError: String? = null
)

class MainViewModel(application: Application) : AndroidViewModel(application) {
    private val store = SecureLocalStore(application)
    private val telemetryCollector = DeviceTelemetryCollector(application, store)
    private val connectivityMonitor = ConnectivityMonitor(application)
    val bleEngine = BleRevocationEngine(application)

    private val _uiState = MutableStateFlow(
        MainUiState(
            screen = if (store.isLoggedIn() && store.getUserProfile() != null) AppScreen.HOME else AppScreen.AUTH,
            savedProfile = store.getUserProfile(),
            isLoggedIn = store.isLoggedIn() && store.getUserProfile() != null,
            passState = store.getPassState(),
            networkStatus = connectivityMonitor.refresh(),
            isBluetoothEnabled = bleEngine.refreshBluetoothState()
        )
    )
    val uiState: StateFlow<MainUiState> = _uiState.asStateFlow()

    init {
        connectivityMonitor.start()
        bleEngine.registerStateMonitor()

        viewModelScope.launch {
            connectivityMonitor.status.collect { netStatus ->
                val currentPass = _uiState.value.passState
                val updatedPass = RevocationPolicy.onConnectivityChanged(currentPass, netStatus.isOnline)
                if (updatedPass != currentPass) {
                    store.savePassState(updatedPass)
                    _uiState.value = _uiState.value.copy(
                        passState = updatedPass,
                        networkStatus = netStatus
                    )
                    if (_uiState.value.screen == AppScreen.SHOW_QR && _uiState.value.isBluetoothEnabled) {
                        regenerateQr()
                    }
                } else {
                    _uiState.value = _uiState.value.copy(networkStatus = netStatus)
                }
            }
        }

        viewModelScope.launch {
            bleEngine.isBluetoothEnabled.collect { btOn ->
                _uiState.value = _uiState.value.copy(isBluetoothEnabled = btOn)
                if (_uiState.value.screen == AppScreen.SHOW_QR) {
                    if (btOn && bleEngine.hasBlePresenterPermissions()) {
                        startPresenterBleListener()
                        if (_uiState.value.generatedQr == null) {
                            regenerateQr()
                        }
                    } else {
                        bleEngine.stopListening()
                    }
                }
            }
        }

        viewModelScope.launch {
            bleEngine.beaconState.collect { beacon ->
                _uiState.value = _uiState.value.copy(beaconState = beacon)
            }
        }

        viewModelScope.launch {
            bleEngine.listenerState.collect { listener ->
                _uiState.value = _uiState.value.copy(listenerState = listener)
            }
        }
    }

    override fun onCleared() {
        super.onCleared()
        telemetryCollector.stopSensorWarmup()
        bleEngine.unregisterStateMonitor()
        connectivityMonitor.stop()
    }

    fun registerNewUser(firstName: String, lastName: String, pin: String) {
        val f = firstName.trim()
        val l = lastName.trim()
        val p = pin.trim()
        if (f.length < 2 || l.length < 2) {
            _uiState.value = _uiState.value.copy(authError = "Укажите имя и фамилию (минимум по 2 символа)")
            return
        }
        if (p.length < 4) {
            _uiState.value = _uiState.value.copy(authError = "Локальный PIN-код должен содержать минимум 4 символа")
            return
        }
        val profile = UserProfile(
            firstName = f,
            lastName = l,
            pinHashHex = QrPayloadCrypto.hashPin(f, l, p),
            createdAtEpochMs = System.currentTimeMillis()
        )
        store.saveUserProfile(profile)
        store.setLoggedIn(true)
        val loggedPass = RevocationPolicy.appendLog(
            _uiState.value.passState,
            "Локальная регистрация: ${profile.fullName}"
        )
        store.savePassState(loggedPass)
        _uiState.value = _uiState.value.copy(
            savedProfile = profile,
            isLoggedIn = true,
            passState = loggedPass,
            screen = AppScreen.HOME,
            authError = null
        )
    }

    fun loginExistingUser(firstName: String, lastName: String, pin: String) {
        val saved = _uiState.value.savedProfile
        if (saved == null) {
            registerNewUser(firstName, lastName, pin)
            return
        }
        val candidateHash = QrPayloadCrypto.hashPin(firstName, lastName, pin.trim())
        if (candidateHash != saved.pinHashHex) {
            _uiState.value = _uiState.value.copy(
                authError = "Неверное имя, фамилия или локальный PIN-код"
            )
            return
        }
        store.setLoggedIn(true)
        val loggedPass = RevocationPolicy.appendLog(
            _uiState.value.passState,
            "Локальный вход: ${saved.fullName}"
        )
        store.savePassState(loggedPass)
        _uiState.value = _uiState.value.copy(
            isLoggedIn = true,
            passState = loggedPass,
            screen = AppScreen.HOME,
            authError = null
        )
    }

    fun quickUnlockWithPin(pin: String) {
        val saved = _uiState.value.savedProfile ?: return
        loginExistingUser(saved.firstName, saved.lastName, pin)
    }

    fun logout() {
        bleEngine.stopListening()
        bleEngine.stopBeacon()
        telemetryCollector.stopSensorWarmup()
        store.setLoggedIn(false)
        _uiState.value = _uiState.value.copy(
            isLoggedIn = false,
            screen = AppScreen.AUTH,
            generatedQr = null,
            scanOutcome = ScanOutcomeUi.Idle,
            authError = null
        )
    }

    fun navigateTo(screen: AppScreen) {
        when (screen) {
            AppScreen.HOME -> {
                bleEngine.stopBeacon()
                bleEngine.stopListening()
                telemetryCollector.stopSensorWarmup()
                _uiState.value = _uiState.value.copy(
                    screen = AppScreen.HOME,
                    scanOutcome = ScanOutcomeUi.Idle
                )
            }
            AppScreen.SHOW_QR -> {
                bleEngine.stopBeacon()
                telemetryCollector.startSensorWarmup()
                bleEngine.refreshBluetoothState()
                connectivityMonitor.refresh()
                _uiState.value = _uiState.value.copy(screen = AppScreen.SHOW_QR)
                if (_uiState.value.isBluetoothEnabled && bleEngine.hasBlePresenterPermissions()) {
                    startPresenterBleListener()
                    regenerateQr()
                }
            }
            AppScreen.SCAN_QR -> {
                bleEngine.stopListening()
                telemetryCollector.stopSensorWarmup()
                bleEngine.refreshBluetoothState()
                connectivityMonitor.refresh()
                _uiState.value = _uiState.value.copy(
                    screen = AppScreen.SCAN_QR,
                    scanOutcome = ScanOutcomeUi.Idle
                )
            }
            AppScreen.AUTH -> logout()
        }
    }

    fun onPermissionsOrBluetoothUpdated() {
        val btOn = bleEngine.refreshBluetoothState()
        _uiState.value = _uiState.value.copy(isBluetoothEnabled = btOn)
        if (_uiState.value.screen == AppScreen.SHOW_QR && btOn && bleEngine.hasBlePresenterPermissions()) {
            startPresenterBleListener()
            regenerateQr()
        }
    }

    fun regenerateQr() {
        val profile = _uiState.value.savedProfile ?: return
        if (!_uiState.value.isBluetoothEnabled || !bleEngine.hasBlePresenterPermissions()) return
        if (_uiState.value.isGeneratingQr) return

        _uiState.value = _uiState.value.copy(isGeneratingQr = true)
        viewModelScope.launch {
            val net = connectivityMonitor.refresh()
            val updatedPass = RevocationPolicy.nextCodeCounter(
                RevocationPolicy.onConnectivityChanged(_uiState.value.passState, net.isOnline)
            )
            store.savePassState(updatedPass)

            val result = withContext(Dispatchers.Default) {
                val telemetry = telemetryCollector.collect()
                val status = if (updatedPass.isRejected) PassStatus.REJECTED else PassStatus.VALID
                val envelope = QrPayloadEnvelope(
                    version = 1,
                    status = status,
                    firstName = profile.firstName,
                    lastName = profile.lastName,
                    sessionTokenHex = updatedPass.sessionTokenHex,
                    codeCounter = updatedPass.codeCounter,
                    nonceHex = QrPayloadCrypto.randomBytesHex(16),
                    issuedAtEpochMs = System.currentTimeMillis(),
                    bleMark = if (updatedPass.isRejected) updatedPass.bleMark else null,
                    telemetry = telemetry
                )
                val encrypted = QrPayloadCrypto.encryptEnvelope(envelope)
                val bmp = QrBitmapGenerator.generate(encrypted, sizePx = 920)
                val timeLabel = SimpleDateFormat("HH:mm:ss", Locale.getDefault()).format(Date(envelope.issuedAtEpochMs))
                GeneratedQrUi(
                    qrRawText = encrypted,
                    bitmap = bmp,
                    envelope = envelope,
                    generatedAtLabel = timeLabel
                )
            }

            _uiState.value = _uiState.value.copy(
                passState = updatedPass,
                networkStatus = net,
                generatedQr = result,
                isGeneratingQr = false
            )
        }
    }

    fun onQrScannedFromCamera(rawText: String) {
        if (_uiState.value.scanOutcome !is ScanOutcomeUi.Idle) return
        if (!_uiState.value.isBluetoothEnabled) return

        vibrateShort()

        val decoded = QrPayloadCrypto.decryptEnvelope(rawText)
        if (decoded.isFailure) {
            _uiState.value = _uiState.value.copy(
                scanOutcome = ScanOutcomeUi.Invalid(
                    decoded.exceptionOrNull()?.message ?: "Неизвестный формат QR-кода"
                )
            )
            return
        }

        val envelope = decoded.getOrThrow()
        val alreadyScannedLocally = store.getScannedSessionTokens()
            .contains(envelope.sessionTokenHex.lowercase())

        if (envelope.status == PassStatus.REJECTED) {
            val markId = envelope.bleMark?.markIdHex ?: "—"
            val logged = RevocationPolicy.appendLog(
                _uiState.value.passState,
                "Скан ОТКЛОНЁН (код уже помечен BLE-меткой $markId): ${envelope.firstName} ${envelope.lastName}"
            )
            store.savePassState(logged)
            _uiState.value = _uiState.value.copy(
                passState = logged,
                scanOutcome = ScanOutcomeUi.Rejected(
                    envelope = envelope,
                    reason = "Внутри QR-кода зашит статус ОТКЛОНЕНО (BLE-метка $markId до подключения к интернету)"
                )
            )
            return
        }

        if (alreadyScannedLocally) {
            val logged = RevocationPolicy.appendLog(
                _uiState.value.passState,
                "Повторный скан ОТКЛОНЁН (${envelope.firstName} ${envelope.lastName}), повторная BLE-метка"
            )
            store.savePassState(logged)
            bleEngine.startBeacon(envelope.sessionTokenHex, durationSeconds = 30)
            _uiState.value = _uiState.value.copy(
                passState = logged,
                scanOutcome = ScanOutcomeUi.Rejected(
                    envelope = envelope,
                    reason = "Сессия ${envelope.sessionTokenHex.take(8)}… уже была отсканирована ранее — повторно ОТКЛОНЕНО"
                )
            )
            return
        }

        // First valid scan -> ACCEPT and emit BLE revocation beacon!
        store.markSessionTokenScanned(envelope.sessionTokenHex)
        val logged = RevocationPolicy.appendLog(
            _uiState.value.passState,
            "Скан ПРИНЯТ: ${envelope.firstName} ${envelope.lastName} — запущена BLE-метка"
        )
        store.savePassState(logged)
        bleEngine.startBeacon(envelope.sessionTokenHex, durationSeconds = 30)

        _uiState.value = _uiState.value.copy(
            passState = logged,
            scanOutcome = ScanOutcomeUi.Accepted(envelope = envelope)
        )
    }

    fun resetScanOutcome() {
        _uiState.value = _uiState.value.copy(scanOutcome = ScanOutcomeUi.Idle)
    }

    fun stopBeaconManually() {
        bleEngine.stopBeacon()
    }

    fun resendBeaconForEnvelope(sessionTokenHex: String) {
        bleEngine.startBeacon(sessionTokenHex, durationSeconds = 30)
    }

    private fun startPresenterBleListener() {
        bleEngine.startListening(
            activeSessionTokenProvider = { _uiState.value.passState.sessionTokenHex },
            onMarkDetected = { markInfo ->
                handleIncomingBleMark(markInfo)
            }
        )
    }

    private fun handleIncomingBleMark(mark: BleMarkInfo) {
        val currentPass = _uiState.value.passState
        val isOnline = connectivityMonitor.refresh().isOnline
        val updated = RevocationPolicy.onBleMarkReceived(currentPass, mark, isOnline)
        if (updated != currentPass) {
            store.savePassState(updated)
            vibrateShort()
            _uiState.value = _uiState.value.copy(passState = updated)
            if (_uiState.value.screen == AppScreen.SHOW_QR) {
                regenerateQr()
            }
        }
    }

    @Suppress("DEPRECATION")
    private fun vibrateShort() {
        val ctx = getApplication<Application>()
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                val vm = ctx.getSystemService(Context.VIBRATOR_MANAGER_SERVICE) as? VibratorManager
                vm?.defaultVibrator?.vibrate(
                    VibrationEffect.createOneShot(120, VibrationEffect.DEFAULT_AMPLITUDE)
                )
            } else {
                val v = ctx.getSystemService(Context.VIBRATOR_SERVICE) as? Vibrator
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    v?.vibrate(VibrationEffect.createOneShot(120, VibrationEffect.DEFAULT_AMPLITUDE))
                } else {
                    v?.vibrate(120)
                }
            }
        }
    }
}
