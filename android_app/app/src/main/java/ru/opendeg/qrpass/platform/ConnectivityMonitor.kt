package ru.opendeg.qrpass.platform

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.wifi.WifiManager
import android.provider.Settings
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

data class NetworkStatus(
    val isOnline: Boolean = false,
    val isWifiConnected: Boolean = false,
    val isAirplaneModeOn: Boolean = false,
    val summaryLabel: String = "Офлайн"
)

class ConnectivityMonitor(private val context: Context) {
    private val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager

    private val _status = MutableStateFlow(readCurrentStatus())
    val status: StateFlow<NetworkStatus> = _status.asStateFlow()

    private var registered = false

    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            refresh()
        }

        override fun onLost(network: Network) {
            refresh()
        }

        override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
            refresh()
        }
    }

    private val systemReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            refresh()
        }
    }

    fun start() {
        if (registered) return
        registered = true
        refresh()
        runCatching { cm.registerDefaultNetworkCallback(networkCallback) }
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_AIRPLANE_MODE_CHANGED)
            addAction(WifiManager.WIFI_STATE_CHANGED_ACTION)
        }
        context.registerReceiver(systemReceiver, filter)
    }

    fun stop() {
        if (!registered) return
        registered = false
        runCatching { cm.unregisterNetworkCallback(networkCallback) }
        runCatching { context.unregisterReceiver(systemReceiver) }
    }

    fun refresh(): NetworkStatus {
        val current = readCurrentStatus()
        _status.value = current
        return current
    }

    private fun readCurrentStatus(): NetworkStatus {
        val airplane = Settings.Global.getInt(
            context.contentResolver,
            Settings.Global.AIRPLANE_MODE_ON,
            0
        ) != 0

        val net = cm.activeNetwork
        val caps = cm.getNetworkCapabilities(net)
        val hasInternet = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) == true
        val validated = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true
        val wifi = caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true
        val cellular = caps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true

        // In offline mode / airplane mode, validated is false.
        // We require NET_CAPABILITY_INTERNET + NET_CAPABILITY_VALIDATED so captive/local-only Wi-Fi without internet doesn't prematurely clear rejection.
        val isOnline = hasInternet && validated && !airplane

        val label = when {
            isOnline && wifi -> "Онлайн (Wi-Fi)"
            isOnline && cellular -> "Онлайн (Мобильная сеть)"
            isOnline -> "Онлайн"
            airplane -> "Офлайн (Режим полёта)"
            hasInternet && !validated -> "Нет доступа к интернету"
            else -> "Офлайн"
        }
        return NetworkStatus(
            isOnline = isOnline,
            isWifiConnected = wifi,
            isAirplaneModeOn = airplane,
            summaryLabel = label
        )
    }
}
