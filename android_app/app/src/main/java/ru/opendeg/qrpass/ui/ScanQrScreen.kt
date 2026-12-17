package ru.opendeg.qrpass.ui

import android.view.ViewGroup
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.BluetoothSearching
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Error
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import ru.opendeg.qrpass.platform.BeaconBroadcastState
import ru.opendeg.qrpass.platform.QrCameraAnalyzer
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.Executors

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ScanQrScreen(
    isBluetoothEnabled: Boolean,
    hasScannerPermissions: Boolean,
    beaconState: BeaconBroadcastState,
    scanOutcome: ScanOutcomeUi,
    onBack: () -> Unit,
    onRequestPermissions: () -> Unit,
    onEnableBluetooth: () -> Unit,
    onQrScanned: (String) -> Unit,
    onScanNext: () -> Unit,
    onResendBeacon: (String) -> Unit,
    onStopBeacon: () -> Unit
) {
    Scaffold(
        containerColor = AppColors.Background,
        topBar = {
            TopAppBar(
                title = { Text("Сканировать QR-код") },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Назад")
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = AppColors.Surface)
            )
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            if (!isBluetoothEnabled || !hasScannerPermissions) {
                BluetoothGateCard(
                    title = "Для сканирования нужен Bluetooth и камера",
                    description = "При сканировании QR-кода Bluetooth должен быть включён, чтобы сразу после проверки подать BLE-метку предъявителю.",
                    isBluetoothEnabled = isBluetoothEnabled,
                    hasPermissions = hasScannerPermissions,
                    onRequestPermissions = onRequestPermissions,
                    onEnableBluetooth = onEnableBluetooth
                )
                return@Scaffold
            }

            // Live BLE Beacon Banner
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(
                    containerColor = if (beaconState.isAdvertising) AppColors.PrimaryContainer else AppColors.Surface
                ),
                border = BorderStroke(1.dp, AppColors.Border),
                shape = RoundedCornerShape(12.dp)
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.weight(1f)
                    ) {
                        Icon(
                            imageVector = Icons.Default.BluetoothSearching,
                            contentDescription = null,
                            tint = AppColors.Primary
                        )
                        Spacer(Modifier.width(10.dp))
                        Text(
                            text = if (beaconState.isAdvertising) {
                                "${beaconState.statusMessage} (${beaconState.remainingSeconds} с)"
                            } else {
                                beaconState.statusMessage
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = AppColors.TextPrimary
                        )
                    }
                    if (beaconState.isAdvertising) {
                        OutlinedButton(onClick = onStopBeacon) {
                            Text("Стоп")
                        }
                    }
                }
            }

            when (scanOutcome) {
                is ScanOutcomeUi.Idle -> {
                    Text(
                        text = "Наведите камеру на зашифрованный QR-код",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold
                    )
                    QrCameraPreviewBox(
                        isPaused = false,
                        onQrDetected = onQrScanned
                    )
                    Text(
                        text = "Расшифровка AES-256-GCM выполняется полностью локально. После успешного скана автоматически отправляется BLE-метка.",
                        style = MaterialTheme.typography.bodySmall,
                        color = AppColors.TextSecondary
                    )
                }

                is ScanOutcomeUi.Accepted -> {
                    val env = scanOutcome.envelope
                    val fmt = remember { SimpleDateFormat("dd.MM.yyyy HH:mm:ss", Locale.getDefault()) }
                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        colors = CardDefaults.cardColors(containerColor = AppColors.AcceptedBg),
                        border = BorderStroke(2.dp, AppColors.AcceptedFg),
                        shape = RoundedCornerShape(16.dp)
                    ) {
                        Column(
                            modifier = Modifier.padding(18.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(
                                    imageVector = Icons.Default.CheckCircle,
                                    contentDescription = null,
                                    tint = AppColors.AcceptedFg
                                )
                                Spacer(Modifier.width(8.dp))
                                Text(
                                    text = "ПРИНЯТО • КОД ДЕЙСТВИТЕЛЕН",
                                    style = MaterialTheme.typography.titleMedium,
                                    fontWeight = FontWeight.Bold,
                                    color = AppColors.AcceptedFg
                                )
                            }
                            Text(
                                text = "${env.firstName} ${env.lastName}",
                                style = MaterialTheme.typography.headlineSmall,
                                fontWeight = FontWeight.Bold,
                                color = AppColors.TextPrimary
                            )
                            Text(
                                text = "Выдан: ${fmt.format(Date(env.issuedAtEpochMs))} • Код #${env.codeCounter}",
                                style = MaterialTheme.typography.bodySmall,
                                color = AppColors.TextSecondary
                            )
                            Text(
                                text = "Сессия: ${env.sessionTokenHex} • BLE-метка отправлена.",
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = FontFamily.Monospace,
                                color = AppColors.AcceptedFg
                            )
                        }
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        OutlinedButton(
                            onClick = { onResendBeacon(env.sessionTokenHex) },
                            modifier = Modifier.weight(1f)
                        ) {
                            Text("Повторить BLE")
                        }
                        Button(
                            onClick = onScanNext,
                            modifier = Modifier.weight(1f),
                            colors = ButtonDefaults.buttonColors(containerColor = AppColors.Primary)
                        ) {
                            Text("Сканировать ещё")
                        }
                    }

                    TelemetryDetailsCard(
                        telemetry = env.telemetry,
                        initiallyExpanded = true
                    )
                }

                is ScanOutcomeUi.Rejected -> {
                    val env = scanOutcome.envelope
                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        colors = CardDefaults.cardColors(containerColor = AppColors.RejectedBg),
                        border = BorderStroke(2.dp, AppColors.RejectedFg),
                        shape = RoundedCornerShape(16.dp)
                    ) {
                        Column(
                            modifier = Modifier.padding(18.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(
                                    imageVector = Icons.Default.Error,
                                    contentDescription = null,
                                    tint = AppColors.RejectedFg
                                )
                                Spacer(Modifier.width(8.dp))
                                Text(
                                    text = "ОТКЛОНЕНО",
                                    style = MaterialTheme.typography.titleLarge,
                                    fontWeight = FontWeight.Bold,
                                    color = AppColors.RejectedFg
                                )
                            }
                            Text(
                                text = "${env.firstName} ${env.lastName}",
                                style = MaterialTheme.typography.headlineSmall,
                                fontWeight = FontWeight.Bold,
                                color = AppColors.TextPrimary
                            )
                            Text(
                                text = scanOutcome.reason,
                                style = MaterialTheme.typography.bodyMedium,
                                color = AppColors.RejectedFg
                            )
                            if (env.bleMark != null) {
                                Text(
                                    text = "BLE-метка: ${env.bleMark.markIdHex} • RSSI ${env.bleMark.rssi} дБм • ${env.bleMark.sourceDescription}",
                                    style = MaterialTheme.typography.bodySmall,
                                    fontFamily = FontFamily.Monospace,
                                    color = AppColors.TextSecondary
                                )
                            }
                        }
                    }

                    Button(
                        onClick = onScanNext,
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(48.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = AppColors.Primary)
                    ) {
                        Text("Сканировать следующий QR")
                    }

                    TelemetryDetailsCard(
                        telemetry = env.telemetry,
                        initiallyExpanded = true
                    )
                }

                is ScanOutcomeUi.Invalid -> {
                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        colors = CardDefaults.cardColors(containerColor = AppColors.WarningBg),
                        border = BorderStroke(1.5.dp, AppColors.WarningFg),
                        shape = RoundedCornerShape(16.dp)
                    ) {
                        Column(
                            modifier = Modifier.padding(18.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Text(
                                text = "Не удалось расшифровать QR-код",
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.Bold,
                                color = AppColors.WarningFg
                            )
                            Text(
                                text = scanOutcome.errorMessage,
                                style = MaterialTheme.typography.bodyMedium,
                                color = AppColors.TextPrimary
                            )
                        }
                    }
                    Button(
                        onClick = onScanNext,
                        modifier = Modifier.fillMaxWidth(),
                        colors = ButtonDefaults.buttonColors(containerColor = AppColors.Primary)
                    ) {
                        Text("Попробовать снова")
                    }
                }
            }
        }
    }
}

@Composable
private fun QrCameraPreviewBox(
    isPaused: Boolean,
    onQrDetected: (String) -> Unit
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val pausedState = rememberUpdatedState(isPaused)
    val onDetectedState = rememberUpdatedState(onQrDetected)
    val executor = remember { Executors.newSingleThreadExecutor() }

    DisposableEffect(Unit) {
        onDispose { executor.shutdown() }
    }

    Box(
        modifier = Modifier
            .fillMaxWidth()
            .height(340.dp)
            .clip(RoundedCornerShape(16.dp))
    ) {
        AndroidView(
            modifier = Modifier.fillMaxSize(),
            factory = { ctx ->
                val previewView = PreviewView(ctx).apply {
                    layoutParams = ViewGroup.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.MATCH_PARENT
                    )
                }
                val cameraProviderFuture = ProcessCameraProvider.getInstance(ctx)
                cameraProviderFuture.addListener({
                    val cameraProvider = cameraProviderFuture.get()
                    val preview = Preview.Builder().build().also {
                        it.setSurfaceProvider(previewView.surfaceProvider)
                    }
                    val analyzer = ImageAnalysis.Builder()
                        .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                        .build()
                        .also { analysis ->
                            analysis.setAnalyzer(
                                executor,
                                QrCameraAnalyzer(
                                    isPaused = { pausedState.value },
                                    onQrDetected = { raw ->
                                        ContextCompat.getMainExecutor(ctx).execute {
                                            onDetectedState.value(raw)
                                        }
                                    }
                                )
                            )
                        }

                    runCatching {
                        cameraProvider.unbindAll()
                        cameraProvider.bindToLifecycle(
                            lifecycleOwner,
                            CameraSelector.DEFAULT_BACK_CAMERA,
                            preview,
                            analyzer
                        )
                    }
                }, ContextCompat.getMainExecutor(ctx))
                previewView
            }
        )
    }
}
