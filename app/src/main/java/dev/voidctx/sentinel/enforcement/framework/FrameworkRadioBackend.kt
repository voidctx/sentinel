package dev.voidctx.sentinel.enforcement.framework

import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.pm.PackageManager
import android.location.LocationManager
import android.net.wifi.WifiManager
import android.nfc.NfcAdapter
import android.telephony.TelephonyManager

data class RadioStates(
    val wifiPresent: Boolean,
    val wifiEnabled: Boolean?,
    val bluetoothPresent: Boolean,
    val bluetoothEnabled: Boolean?,
    val nfcPresent: Boolean,
    val nfcEnabled: Boolean?,
    val cellularPresent: Boolean,
    val cellularDataEnabled: Boolean?,
    val gnssPresent: Boolean,
    val gnssEnabled: Boolean?,
)

class FrameworkRadioBackend(private val context: Context) {

    fun queryStates(): RadioStates {
        val pm = context.packageManager

        val wifiPresent = pm.hasSystemFeature(PackageManager.FEATURE_WIFI)
        val wifiEnabled = if (wifiPresent) {
            runCatching {
                (context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager)?.isWifiEnabled
            }.getOrNull()
        } else null

        val btPresent = pm.hasSystemFeature(PackageManager.FEATURE_BLUETOOTH)
        val btEnabled = if (btPresent) {
            runCatching {
                (context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager)?.adapter?.isEnabled
            }.getOrNull()
        } else null

        val nfcAdapter = runCatching { NfcAdapter.getDefaultAdapter(context) }.getOrNull()
        val nfcPresent = pm.hasSystemFeature(PackageManager.FEATURE_NFC) && nfcAdapter != null
        val nfcEnabled = if (nfcPresent) runCatching { nfcAdapter.isEnabled }.getOrNull() else null

        val cellPresent = pm.hasSystemFeature(PackageManager.FEATURE_TELEPHONY)
        val cellEnabled = if (cellPresent) {
            runCatching {
                (context.getSystemService(Context.TELEPHONY_SERVICE) as? TelephonyManager)?.isDataEnabled
            }.getOrNull()
        } else null

        val gnssPresent = pm.hasSystemFeature(PackageManager.FEATURE_LOCATION_GPS)
        val gnssEnabled = if (gnssPresent) {
            runCatching {
                (context.getSystemService(Context.LOCATION_SERVICE) as? LocationManager)?.isLocationEnabled
            }.getOrNull()
        } else null

        return RadioStates(
            wifiPresent = wifiPresent,
            wifiEnabled = wifiEnabled,
            bluetoothPresent = btPresent,
            bluetoothEnabled = btEnabled,
            nfcPresent = nfcPresent,
            nfcEnabled = nfcEnabled,
            cellularPresent = cellPresent,
            cellularDataEnabled = cellEnabled,
            gnssPresent = gnssPresent,
            gnssEnabled = gnssEnabled,
        )
    }
}
