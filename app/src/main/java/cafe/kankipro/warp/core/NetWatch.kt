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
 * [SETTLE_MS], so a flicker does not tear the tunnel down. WarpService then brings the tunnel up again
 * at once with the new network's own saved lists (top 50, reserve), so it does not freeze on a socket
 * of the old one.
 */
class NetWatch(ctx: Context) {
    private val cm = ctx.getSystemService(ConnectivityManager::class.java)
    private val nets = LinkedHashMap<Network, Boolean>() // network → is Wi-Fi (or wired)
    private val switch = NetSwitch(SETTLE_MS)
    private val since = NetSince()

    private val cb = object : ConnectivityManager.NetworkCallback() {
        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
            synchronized(nets) {
                nets[network] = !caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)
                since.note(current()?.toString(), SystemClock.elapsedRealtime())
            }
        }

        override fun onLost(network: Network) {
            synchronized(nets) {
                nets.remove(network)
                since.note(current()?.toString(), SystemClock.elapsedRealtime())
            }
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

    /** What kind of network that is now. */
    fun kind(): NetKind? = synchronized(nets) {
        val n = current() ?: return null
        if (nets[n] == true) NetKind.WIFI else NetKind.MOBILE
    }

    /** True once, when the network traffic leaves by has changed and settled. */
    fun changed(): Boolean = switch.observe(current()?.toString(), since.since, SystemClock.elapsedRealtime())

    fun close() {
        runCatching { cm.unregisterNetworkCallback(cb) }
    }

    companion object {
        const val SETTLE_MS = 1500L
    }
}

/**
 * When the network traffic leaves by last really changed. Android calls back for every change of a
 * network's capabilities (signal strength, bandwidth, validation) many times a minute: those leave
 * [since] alone, or a switch would never settle.
 */
class NetSince {
    private var last: String? = null
    @Volatile var since = 0L
        private set

    fun note(current: String?, now: Long) {
        if (current == last) return
        last = current
        since = now
    }
}

/**
 * The decision of [NetWatch.changed], with no Android in it: the first network seen is the one the
 * tunnel runs on; another one counts once it has been there [settleMs] (a flicker back and forth
 * does not), and then it is the one the tunnel runs on. No network at all (between two) never counts.
 */
class NetSwitch(private val settleMs: Long) {
    private var bound: String? = null

    fun observe(current: String?, since: Long, now: Long): Boolean {
        val c = current ?: return false
        if (bound == null) { bound = c; return false }
        if (c == bound || now - since < settleMs) return false
        bound = c
        return true
    }
}
