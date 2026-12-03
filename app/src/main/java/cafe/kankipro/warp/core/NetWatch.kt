package cafe.kankipro.warp.core

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.SystemClock

/**
 * Follows the phone's real networks (not the VPN itself) while a tunnel runs, to tell when it moved
 * from Wi-Fi to mobile data or back. [changed] says so once the new network has been there for
 * [SETTLE_MS], so a flicker does not tear the tunnel down.
 */
class NetWatch(ctx: Context) {
    private val cm = ctx.getSystemService(ConnectivityManager::class.java)
    private val nets = LinkedHashMap<Network, Boolean>() // network → is Wi-Fi (or wired)
    @Volatile private var bound: Network? = null
    @Volatile private var since = 0L

    private val cb = object : ConnectivityManager.NetworkCallback() {
        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
            synchronized(nets) { nets[network] = !caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) }
            since = SystemClock.elapsedRealtime()
        }

        override fun onLost(network: Network) {
            synchronized(nets) { nets.remove(network) }
            since = SystemClock.elapsedRealtime()
        }
    }

    init {
        runCatching {
            cm.registerNetworkCallback(
                NetworkRequest.Builder()
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    .build(),
                cb,
            )
        }
    }

    /** The network traffic leaves by: Wi-Fi when there is one, else mobile data. */
    fun current(): Network? = synchronized(nets) { nets.entries.firstOrNull { it.value }?.key ?: nets.keys.firstOrNull() }

    /** True once, when the network traffic leaves by has changed and settled. */
    fun changed(): Boolean {
        val now = current() ?: return false
        if (bound == null) { bound = now; return false }
        if (now == bound || SystemClock.elapsedRealtime() - since < SETTLE_MS) return false
        bound = now
        return true
    }

    fun close() {
        runCatching { cm.unregisterNetworkCallback(cb) }
    }

    companion object {
        const val SETTLE_MS = 1500L
    }
}
