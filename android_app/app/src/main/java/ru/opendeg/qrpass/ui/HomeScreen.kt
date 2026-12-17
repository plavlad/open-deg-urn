package ru.opendeg.qrpass.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.Logout
import androidx.compose.material.icons.filled.Bluetooth
import androidx.compose.material.icons.filled.BluetoothDisabled
import androidx.compose.material.icons.filled.QrCode2
import androidx.compose.material.icons.filled.QrCodeScanner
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
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import ru.opendeg.qrpass.core.PassStateSnapshot
import ru.opendeg.qrpass.core.UserProfile
import ru.opendeg.qrpass.platform.NetworkStatus

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HomeScreen(
    profile: UserProfile,
    passState: PassStateSnapshot,
    networkStatus: NetworkStatus,
    isBluetoothEnabled: Boolean,
    onEnableBluetooth: () -> Unit,
    onOpenShowQr: () -> Unit,
    onOpenScanQr: () -> Unit,
    onLogout: () -> Unit
) {
    Scaffold(
        containerColor = AppColors.Background,
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text(
                            text = profile.fullName,
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            text = "Сессия ${passState.sessionTokenHex.take(8)}… • Кодов: ${passState.codeCounter}",
                            style = MaterialTheme.typography.labelSmall,
                            fontFamily = FontFamily.Monospace,
                            color = AppColors.TextSecondary
                        )
                    }
                },
                actions = {
                    IconButton(onClick = onLogout) {
                        Icon(
                            imageVector = Icons.AutoMirrored.Filled.Logout,
                            contentDescription = "Выйти"
                        )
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
            verticalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            // Current state badges
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(containerColor = AppColors.Surface),
                border = BorderStroke(1.dp, AppColors.Border),
                shape = RoundedCornerShape(14.dp)
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Text(
                        text = "Состояние устройства",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        StatusPill(
                            text = if (isBluetoothEnabled) "Bluetooth ВКЛ" else "Bluetooth ВЫКЛ",
                            bgColor = if (isBluetoothEnabled) AppColors.AcceptedBg else AppColors.RejectedBg,
                            fgColor = if (isBluetoothEnabled) AppColors.AcceptedFg else AppColors.RejectedFg
                        )
                        StatusPill(
                            text = networkStatus.summaryLabel,
                            bgColor = if (networkStatus.isOnline) AppColors.PrimaryContainer else AppColors.SurfaceVariant,
                            fgColor = if (networkStatus.isOnline) AppColors.OnPrimaryContainer else AppColors.TextSecondary
                        )
                    }
                    StatusPill(
                        text = if (passState.isRejected) {
                            "Статус кода: ОТКЛОНЕНО (BLE-метка до интернета)"
                        } else {
                            "Статус кода: ДЕЙСТВИТЕЛЕН"
                        },
                        bgColor = if (passState.isRejected) AppColors.RejectedBg else AppColors.AcceptedBg,
                        fgColor = if (passState.isRejected) AppColors.RejectedFg else AppColors.AcceptedFg
                    )
                    if (!isBluetoothEnabled) {
                        OutlinedButton(
                            onClick = onEnableBluetooth,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Icon(Icons.Default.BluetoothDisabled, contentDescription = null)
                            Spacer(Modifier.width(8.dp))
                            Text("Включить Bluetooth для работы")
                        }
                    }
                }
            }

            Text(
                text = "Выберите действие",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Bold
            )

            ActionModeCard(
                icon = Icons.Default.QrCode2,
                title = "Получить QR-код",
                subtitle = "Сгенерировать уникальный зашифрованный QR с вашим именем, фамилией и параметрами телефона. Требует включённый Bluetooth.",
                badgeText = if (passState.isRejected) "Выдаст ОТКЛОНЕНО" else "Режим предъявления",
                badgeBg = if (passState.isRejected) AppColors.RejectedBg else AppColors.PrimaryContainer,
                badgeFg = if (passState.isRejected) AppColors.RejectedFg else AppColors.OnPrimaryContainer,
                onClick = onOpenShowQr
            )

            ActionModeCard(
                icon = Icons.Default.QrCodeScanner,
                title = "Сканировать QR-код",
                subtitle = "Расшифровать чужой QR-код, проверить статус и телеметрию устройства, и автоматически подать BLE-метку после скана.",
                badgeText = "Режим сканера + BLE-метка",
                badgeBg = AppColors.AcceptedBg,
                badgeFg = AppColors.AcceptedFg,
                onClick = onOpenScanQr
            )

            if (passState.recentLog.isNotEmpty()) {
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(containerColor = AppColors.Surface),
                    border = BorderStroke(1.dp, AppColors.Border),
                    shape = RoundedCornerShape(14.dp)
                ) {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(
                                imageVector = Icons.Default.Bluetooth,
                                contentDescription = null,
                                tint = AppColors.Primary,
                                modifier = Modifier.size(18.dp)
                            )
                            Spacer(Modifier.width(8.dp))
                            Text(
                                text = "Локальный журнал событий",
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.Bold
                            )
                        }
                        passState.recentLog.take(8).forEach { entry ->
                            Text(
                                text = entry,
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = FontFamily.Monospace,
                                color = AppColors.TextSecondary
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun ActionModeCard(
    icon: ImageVector,
    title: String,
    subtitle: String,
    badgeText: String,
    badgeBg: androidx.compose.ui.graphics.Color,
    badgeFg: androidx.compose.ui.graphics.Color,
    onClick: () -> Unit
) {
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick),
        colors = CardDefaults.cardColors(containerColor = AppColors.Surface),
        border = BorderStroke(1.5.dp, AppColors.Primary.copy(alpha = 0.25f)),
        shape = RoundedCornerShape(16.dp)
    ) {
        Row(
            modifier = Modifier.padding(18.dp),
            verticalAlignment = Alignment.Top
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = AppColors.Primary,
                modifier = Modifier.size(36.dp)
            )
            Spacer(Modifier.width(14.dp))
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold
                )
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.bodySmall,
                    color = AppColors.TextSecondary
                )
                Spacer(Modifier.height(2.dp))
                StatusPill(text = badgeText, bgColor = badgeBg, fgColor = badgeFg)
            }
        }
    }
}
