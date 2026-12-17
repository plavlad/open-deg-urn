package ru.opendeg.qrpass.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import ru.opendeg.qrpass.core.PassStateSnapshot
import ru.opendeg.qrpass.core.PassStatus
import ru.opendeg.qrpass.core.UserProfile
import ru.opendeg.qrpass.platform.BleListenerState
import ru.opendeg.qrpass.platform.NetworkStatus

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ShowQrScreen(
    profile: UserProfile,
    passState: PassStateSnapshot,
    networkStatus: NetworkStatus,
    isBluetoothEnabled: Boolean,
    hasBlePermissions: Boolean,
    listenerState: BleListenerState,
    generatedQr: GeneratedQrUi?,
    isGenerating: Boolean,
    onBack: () -> Unit,
    onRequestPermissions: () -> Unit,
    onEnableBluetooth: () -> Unit,
    onRegenerate: () -> Unit
) {
    Scaffold(
        containerColor = AppColors.Background,
        topBar = {
            TopAppBar(
                title = { Text("Получить QR-код") },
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
            verticalArrangement = Arrangement.spacedBy(14.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            if (!isBluetoothEnabled || !hasBlePermissions) {
                BluetoothGateCard(
                    title = "Требуется включённый Bluetooth",
                    description = "Для предъявления QR-кода и приёма BLE-метки после сканирования Bluetooth должен быть включён, а разрешения BLE выданы.",
                    isBluetoothEnabled = isBluetoothEnabled,
                    hasPermissions = hasBlePermissions,
                    onRequestPermissions = onRequestPermissions,
                    onEnableBluetooth = onEnableBluetooth
                )
                return@Scaffold
            }

            // Status Banner
            val isRejected = passState.isRejected
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(
                    containerColor = if (isRejected) AppColors.RejectedBg else AppColors.AcceptedBg
                ),
                border = BorderStroke(
                    1.dp,
                    if (isRejected) AppColors.RejectedFg else AppColors.AcceptedFg
                ),
                shape = RoundedCornerShape(14.dp)
            ) {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Text(
                        text = if (isRejected) {
                            "СТАТУС: ОТКЛОНЕНО"
                        } else {
                            "СТАТУС: ДЕЙСТВИТЕЛЕН"
                        },
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold,
                        color = if (isRejected) AppColors.RejectedFg else AppColors.AcceptedFg
                    )
                    Text(
                        text = if (isRejected) {
                            val hint = if (passState.wasOnlineAtMark && !passState.sawOfflineSinceMark) {
                                "Отключите и снова подключите интернет для сброса (сеть уже была активна в момент BLE-метки)."
                            } else {
                                "Получена BLE-метка ${passState.bleMark?.markIdHex ?: ""}. Все последующие QR-коды зашифрованы со статусом ОТКЛОНЕНО до подключения к интернету."
                            }
                            hint
                        } else {
                            "Код готов к предъявлению. BLE-приёмник слушает сигнал метки от сканера."
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = AppColors.TextPrimary
                    )
                }
            }

            // BLE & Network quick row
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                StatusPill(
                    text = if (listenerState.isListening) "BLE-приёмник активен" else "BLE-приёмник: ожидание",
                    bgColor = if (listenerState.isListening) AppColors.PrimaryContainer else AppColors.WarningBg,
                    fgColor = if (listenerState.isListening) AppColors.OnPrimaryContainer else AppColors.WarningFg
                )
                StatusPill(
                    text = networkStatus.summaryLabel,
                    bgColor = AppColors.SurfaceVariant,
                    fgColor = AppColors.TextSecondary
                )
            }

            if (!listenerState.lastError.isNullOrBlank()) {
                Text(
                    text = listenerState.lastError,
                    style = MaterialTheme.typography.bodySmall,
                    color = AppColors.RejectedFg
                )
            }

            // QR Code Card
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(containerColor = AppColors.Surface),
                border = BorderStroke(
                    2.dp,
                    if (isRejected) AppColors.RejectedFg else AppColors.Primary
                ),
                shape = RoundedCornerShape(18.dp)
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(18.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Text(
                        text = profile.fullName,
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.Bold,
                        textAlign = TextAlign.Center
                    )

                    if (isGenerating || generatedQr == null) {
                        Box(
                            modifier = Modifier.size(260.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            CircularProgressIndicator()
                        }
                    } else {
                        Image(
                            bitmap = generatedQr.bitmap.asImageBitmap(),
                            contentDescription = "Зашифрованный QR-код",
                            modifier = Modifier.size(280.dp)
                        )
                        val env = generatedQr.envelope
                        Text(
                            text = "Код #${env.codeCounter} • ${generatedQr.generatedAtLabel} • ${
                                if (env.status == PassStatus.REJECTED) "ОТКЛОНЕНО" else "ВАЛИДЕН"
                            }",
                            style = MaterialTheme.typography.labelLarge,
                            fontWeight = FontWeight.SemiBold,
                            color = if (env.status == PassStatus.REJECTED) AppColors.RejectedFg else AppColors.AcceptedFg
                        )
                        Text(
                            text = "Сессия: ${env.sessionTokenHex} • Nonce: ${env.nonceHex.take(12)}…",
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = FontFamily.Monospace,
                            color = AppColors.TextSecondary,
                            textAlign = TextAlign.Center
                        )
                        Text(
                            text = "AES-256-GCM • Длина шифротекста: ${generatedQr.qrRawText.length} симв.",
                            style = MaterialTheme.typography.labelSmall,
                            fontFamily = FontFamily.Monospace,
                            color = AppColors.TextSecondary
                        )
                    }
                }
            }

            Button(
                onClick = onRegenerate,
                enabled = !isGenerating,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(50.dp),
                colors = ButtonDefaults.buttonColors(containerColor = AppColors.Primary)
            ) {
                Icon(Icons.Default.Refresh, contentDescription = null)
                Spacer(Modifier.size(8.dp))
                Text("Сгенерировать новый уникальный QR-код")
            }

            if (generatedQr != null) {
                TelemetryDetailsCard(
                    telemetry = generatedQr.envelope.telemetry,
                    initiallyExpanded = false
                )
            }
        }
    }
}
