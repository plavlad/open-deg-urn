package ru.opendeg.qrpass

import android.bluetooth.BluetoothAdapter
import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import ru.opendeg.qrpass.ui.AppScreen
import ru.opendeg.qrpass.ui.AuthScreen
import ru.opendeg.qrpass.ui.ElectoralQrPassTheme
import ru.opendeg.qrpass.ui.HomeScreen
import ru.opendeg.qrpass.ui.MainViewModel
import ru.opendeg.qrpass.ui.ScanQrScreen
import ru.opendeg.qrpass.ui.ShowQrScreen

class MainActivity : ComponentActivity() {
    private val viewModel: MainViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        setContent {
            ElectoralQrPassTheme {
                val state by viewModel.uiState.collectAsState()

                val permissionLauncher = rememberLauncherForActivityResult(
                    contract = ActivityResultContracts.RequestMultiplePermissions()
                ) {
                    viewModel.onPermissionsOrBluetoothUpdated()
                }

                val enableBtLauncher = rememberLauncherForActivityResult(
                    contract = ActivityResultContracts.StartActivityForResult()
                ) {
                    viewModel.onPermissionsOrBluetoothUpdated()
                }

                val requestEnableBluetooth = {
                    val intent = Intent(BluetoothAdapter.ACTION_REQUEST_ENABLE)
                    enableBtLauncher.launch(intent)
                }

                when (state.screen) {
                    AppScreen.AUTH -> {
                        AuthScreen(
                            savedProfile = state.savedProfile,
                            isRejected = state.passState.isRejected,
                            authError = state.authError,
                            onRegister = viewModel::registerNewUser,
                            onLogin = viewModel::loginExistingUser
                        )
                    }

                    AppScreen.HOME -> {
                        val profile = state.savedProfile
                        if (profile != null) {
                            HomeScreen(
                                profile = profile,
                                passState = state.passState,
                                networkStatus = state.networkStatus,
                                isBluetoothEnabled = state.isBluetoothEnabled,
                                onEnableBluetooth = requestEnableBluetooth,
                                onOpenShowQr = { viewModel.navigateTo(AppScreen.SHOW_QR) },
                                onOpenScanQr = { viewModel.navigateTo(AppScreen.SCAN_QR) },
                                onLogout = viewModel::logout
                            )
                        }
                    }

                    AppScreen.SHOW_QR -> {
                        val profile = state.savedProfile
                        if (profile != null) {
                            ShowQrScreen(
                                profile = profile,
                                passState = state.passState,
                                networkStatus = state.networkStatus,
                                isBluetoothEnabled = state.isBluetoothEnabled,
                                hasBlePermissions = viewModel.bleEngine.hasBlePresenterPermissions(),
                                listenerState = state.listenerState,
                                generatedQr = state.generatedQr,
                                isGenerating = state.isGeneratingQr,
                                onBack = { viewModel.navigateTo(AppScreen.HOME) },
                                onRequestPermissions = {
                                    permissionLauncher.launch(
                                        viewModel.bleEngine.requiredPresenterPermissions().toTypedArray()
                                    )
                                },
                                onEnableBluetooth = requestEnableBluetooth,
                                onRegenerate = viewModel::regenerateQr
                            )
                        }
                    }

                    AppScreen.SCAN_QR -> {
                        ScanQrScreen(
                            isBluetoothEnabled = state.isBluetoothEnabled,
                            hasScannerPermissions = viewModel.bleEngine.hasBleScannerPermissions(),
                            beaconState = state.beaconState,
                            scanOutcome = state.scanOutcome,
                            onBack = { viewModel.navigateTo(AppScreen.HOME) },
                            onRequestPermissions = {
                                permissionLauncher.launch(
                                    viewModel.bleEngine.requiredScannerPermissions().toTypedArray()
                                )
                            },
                            onEnableBluetooth = requestEnableBluetooth,
                            onQrScanned = viewModel::onQrScannedFromCamera,
                            onScanNext = viewModel::resetScanOutcome,
                            onResendBeacon = viewModel::resendBeaconForEnvelope,
                            onStopBeacon = viewModel::stopBeaconManually
                        )
                    }
                }
            }
        }
    }

    override fun onResume() {
        super.onResume()
        viewModel.onPermissionsOrBluetoothUpdated()
    }
}
