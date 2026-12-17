package ru.opendeg.qrpass.core

import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Pure state transition logic for the post-scan BLE rejection lifecycle:
 * - Receiving a BLE mark switches all subsequent QR codes to REJECTED.
 * - The REJECTED state persists until the device connects to the internet.
 *   (If the device was offline at mark time, the first transition to online clears it;
 *    if it happened to be online already during testing, it waits for an offline->online reconnect.)
 */
object RevocationPolicy {
    private const val MAX_LOG_ITEMS = 30

    fun initialSnapshot(tokenGenerator: () -> String = { QrPayloadCrypto.randomBytesHex(8) }): PassStateSnapshot {
        return PassStateSnapshot(
            sessionTokenHex = tokenGenerator(),
            isRejected = false,
            bleMark = null,
            wasOnlineAtMark = false,
            sawOfflineSinceMark = false,
            codeCounter = 0L,
            recentLog = listOf(formatEvent("Локальная сессия инициализирована"))
        )
    }

    fun onBleMarkReceived(
        current: PassStateSnapshot,
        mark: BleMarkInfo,
        isCurrentlyOnline: Boolean
    ): PassStateSnapshot {
        if (current.isRejected && current.bleMark?.markIdHex == mark.markIdHex) {
            return current
        }
        val logLine = formatEvent(
            "Получена BLE-метка ${mark.markIdHex} (RSSI ${mark.rssi} дБм). " +
                "Статус: ОТКЛОНЕНО до подключения к интернету."
        )
        return current.copy(
            isRejected = true,
            bleMark = mark,
            wasOnlineAtMark = isCurrentlyOnline,
            sawOfflineSinceMark = !isCurrentlyOnline,
            recentLog = prependLog(current.recentLog, logLine)
        )
    }

    fun onConnectivityChanged(
        current: PassStateSnapshot,
        isCurrentlyOnline: Boolean,
        tokenGenerator: () -> String = { QrPayloadCrypto.randomBytesHex(8) }
    ): PassStateSnapshot {
        if (!current.isRejected) return current

        if (!isCurrentlyOnline) {
            if (current.sawOfflineSinceMark) return current
            return current.copy(
                sawOfflineSinceMark = true,
                recentLog = prependLog(
                    current.recentLog,
                    formatEvent("Устройство в офлайне — блокировка активна до появления интернета")
                )
            )
        }

        // Device is now online; clear only if it had observed offline state (either at mark time or after).
        if (!current.sawOfflineSinceMark) {
            return current
        }

        val newToken = tokenGenerator()
        val logLine = formatEvent(
            "Подключение к интернету восстановлено — блокировка снята, новая сессия $newToken"
        )
        return current.copy(
            sessionTokenHex = newToken,
            isRejected = false,
            bleMark = null,
            wasOnlineAtMark = false,
            sawOfflineSinceMark = false,
            recentLog = prependLog(current.recentLog, logLine)
        )
    }

    fun nextCodeCounter(current: PassStateSnapshot): PassStateSnapshot {
        return current.copy(codeCounter = current.codeCounter + 1)
    }

    fun appendLog(current: PassStateSnapshot, message: String): PassStateSnapshot {
        return current.copy(recentLog = prependLog(current.recentLog, formatEvent(message)))
    }

    private fun prependLog(existing: List<String>, line: String): List<String> {
        return (listOf(line) + existing).take(MAX_LOG_ITEMS)
    }

    private fun formatEvent(msg: String): String {
        val sdf = SimpleDateFormat("HH:mm:ss", Locale.getDefault())
        return "${sdf.format(Date())} • $msg"
    }
}
