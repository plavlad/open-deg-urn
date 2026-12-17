package ru.opendeg.qrpass.ui

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.BluetoothDisabled
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.Security
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import ru.opendeg.qrpass.core.DeviceTelemetry
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun StatusPill(
    text: String,
    bgColor: Color,
    fgColor: Color,
    modifier: Modifier = Modifier
) {
    Surface(
        modifier = modifier,
        color = bgColor,
        shape = RoundedCornerShape(999.dp)
    ) {
        Text(
            text = text,
            color = fgColor,
            style = MaterialTheme.typography.labelMedium,
            fontWeight = FontWeight.SemiBold,
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp)
        )
    }
}

@Composable
fun BluetoothGateCard(
    title: String,
    description: String,
    isBluetoothEnabled: Boolean,
    hasPermissions: Boolean,
    onRequestPermissions: () -> Unit,
    onEnableBluetooth: () -> Unit
) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = AppColors.WarningBg),
        border = BorderStroke(1.dp, AppColors.WarningFg.copy(alpha = 0.35f)),
        shape = RoundedCornerShape(16.dp)
    ) {
        Column(
            modifier = Modifier.padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(
                    imageVector = if (!isBluetoothEnabled) Icons.Default.BluetoothDisabled else Icons.Default.Security,
                    contentDescription = null,
                    tint = AppColors.WarningFg,
                    modifier = Modifier.size(28.dp)
                )
                Spacer(Modifier.width(12.dp))
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                    color = AppColors.WarningFg
                )
            }
            Text(
                text = description,
                style = MaterialTheme.typography.bodyMedium,
                color = AppColors.TextPrimary
            )
            if (!hasPermissions) {
                Button(
                    onClick = onRequestPermissions,
                    modifier = Modifier.fillMaxWidth(),
                    colors = ButtonDefaults.buttonColors(containerColor = AppColors.Primary)
                ) {
                    Text("Выдать разрешения Bluetooth / камеры")
                }
            }
            if (!isBluetoothEnabled) {
                OutlinedButton(
                    onClick = onEnableBluetooth,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Включить Bluetooth")
                }
            }
        }
    }
}

@Composable
fun TelemetryDetailsCard(
    telemetry: DeviceTelemetry,
    initiallyExpanded: Boolean = false
) {
    var expanded by remember { mutableStateOf(initiallyExpanded) }
    val timeFmt = remember { SimpleDateFormat("dd.MM.yyyy HH:mm:ss", Locale.getDefault()) }

    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = AppColors.Surface),
        border = BorderStroke(1.dp, AppColors.Border),
        shape = RoundedCornerShape(14.dp)
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { expanded = !expanded },
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "Зашифрованная телеметрия устройства",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        text = "Отпечаток: ${telemetry.telemetryDigest.take(16)}… • ${telemetry.sensorsCount} сенс.",
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace,
                        color = AppColors.TextSecondary
                    )
                }
                Icon(
                    imageVector = if (expanded) Icons.Default.ExpandLess else Icons.Default.ExpandMore,
                    contentDescription = null
                )
            }

            AnimatedVisibility(visible = expanded) {
                Column(
                    modifier = Modifier.padding(top = 12.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    HorizontalDivider(color = AppColors.Border)
                    Spacer(Modifier.height(4.dp))
                    TelemetryRow("Режим полёта", if (telemetry.airplaneModeOn) "Включён" else "Выключен")
                    TelemetryRow("Время устройства", timeFmt.format(Date(telemetry.deviceTimeEpochMs)))
                    TelemetryRow("Часовой пояс", "${telemetry.timezoneId} (UTC${if (telemetry.utcOffsetMinutes >= 0) "+" else ""}${telemetry.utcOffsetMinutes / 60})")
                    TelemetryRow("Uptime / Boot", "${telemetry.elapsedRealtimeMs / 1000}с • загрузок: ${telemetry.bootCount}")
                    TelemetryRow("Wi-Fi", if (telemetry.wifiEnabled) (if (telemetry.wifiConnected) "Вкл, подключён (${telemetry.wifiRssi} дБм, ${telemetry.wifiFreqMhz} МГц)" else "Вкл, не подключён") else "Выключен")
                    TelemetryRow("Wi-Fi SSID/BSSID хэш", "${telemetry.wifiSsidHash} / ${telemetry.wifiBssidHash}")
                    TelemetryRow("Bluetooth", if (telemetry.bluetoothEnabled) "Включён (mode ${telemetry.bluetoothScanMode})" else "Выключен")
                    TelemetryRow("Интернет / Транспорт", "${if (telemetry.internetValidated) "Валидный" else "Нет"} • ${telemetry.transportTypes.joinToString("+")}")
                    TelemetryRow("VPN / Тарифная сеть", "${if (telemetry.vpnActive) "VPN активен" else "Без VPN"} • ${if (telemetry.isMetered) "Metered" else "Unmetered"}")
                    TelemetryRow("Батарея", "${telemetry.batteryLevelPct}% (${telemetry.chargeSource}), ${telemetry.batteryTempTenthsC / 10.0}°C, ${telemetry.batteryVoltageMv} мВ")
                    TelemetryRow("Экран / Яркость", "${telemetry.screenWidthPx}×${telemetry.screenHeightPx} (${telemetry.densityDpi} dpi), ярк. ${telemetry.screenBrightness}")
                    TelemetryRow("Устройство", "${telemetry.manufacturer} ${telemetry.model} (Android SDK ${telemetry.sdkInt})")
                    TelemetryRow("ОЗУ / Память", "RAM ${telemetry.availRamBytes / (1024 * 1024)}/${telemetry.totalRamBytes / (1024 * 1024)} МБ • Disk ${telemetry.freeStorageBytes / (1024 * 1024)} МБ своб.")
                    TelemetryRow("NFC / Гео / Dev", "NFC:${boolRu(telemetry.nfcEnabled)} • Geo:${boolRu(telemetry.locationEnabled)} • ADB:${boolRu(telemetry.adbEnabled)}")
                    TelemetryRow(
                        "Сенсоры",
                        "Свет: ${telemetry.lightLux?.let { "%.1f lx".format(it) } ?: "—"} • Магн: ${telemetry.magneticFieldUt?.let { "%.1f мкТл".format(it) } ?: "—"}"
                    )
                    TelemetryRow("ID установки (хэш)", telemetry.deviceInstallHash)
                }
            }
        }
    }
}

@Composable
private fun TelemetryRow(label: String, value: String) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodySmall,
            color = AppColors.TextSecondary,
            modifier = Modifier.weight(0.45f)
        )
        Text(
            text = value,
            style = MaterialTheme.typography.bodySmall,
            fontFamily = FontFamily.Monospace,
            color = AppColors.TextPrimary,
            modifier = Modifier.weight(0.55f)
        )
    }
}

private fun boolRu(v: Boolean): String = if (v) "Да" else "Нет"
