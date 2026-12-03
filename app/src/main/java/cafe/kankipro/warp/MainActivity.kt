package cafe.kankipro.warp

import android.Manifest
import android.net.VpnService
import android.os.Build
import cafe.kankipro.warp.ui.Tab
import cafe.kankipro.warp.core.ZeroTrust
import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withTimeoutOrNull
import cafe.kankipro.warp.core.ScanJob
import cafe.kankipro.warp.core.CrashLog
import cafe.kankipro.warp.core.Engine
import cafe.kankipro.warp.core.Kanki
import cafe.kankipro.warp.core.IpTest
import cafe.kankipro.warp.core.Transport
import cafe.kankipro.warp.core.Phase
import cafe.kankipro.warp.core.Prefs
import cafe.kankipro.warp.service.WarpService
import cafe.kankipro.warp.ui.App
import cafe.kankipro.warp.ui.K
import cafe.kankipro.warp.ui.KankiTheme

class MainActivity : ComponentActivity() {
    /** What to do once Android grants the VPN: connect, or run the gamer scan (it connects for a moment). */
    private var afterVpn: () -> Unit = { start() }
    private val askVpn = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if (VpnService.prepare(this) == null) afterVpn()
    }
    private val askNotify = registerForActivityResult(ActivityResultContracts.RequestPermission()) {}

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // first: a crash from here on is on disk, and the last one (if any) is on the «گزارش» screen
        CrashLog.install(applicationContext)
        enableEdgeToEdge()
        if (Build.VERSION.SDK_INT >= 33) askNotify.launch(Manifest.permission.POST_NOTIFICATIONS)
        var options by mutableStateOf(Prefs.options(this))
        // opened from Cloudflare's Zero Trust enrolment link: join, in gamer mode, on the settings tab
        val fromLink = zeroTrustLink(intent)
        if (fromLink && !options.gamer) { options = options.copy(gamer = true); Prefs.save(this, options) }
        Prefs.loadMasque199(applicationContext)
        // every protocol's WARP account now, not when connecting
        lifecycleScope.launch { Engine.prepareAll(applicationContext) }
        setContent {
            KankiTheme {
                Box(Modifier.fillMaxSize().background(K.night).safeDrawingPadding()) {
                    App(
                        options = options,
                        onOptions = {
                            // another mode, protocol or Z switch: the last error was not about this one
                            if (Engine.scopeChanged(options, it)) { Engine.clearError(); ZeroTrust.clearError() }
                            options = it; Prefs.save(this@MainActivity, it)
                        },
                        onToggle = { toggle() },
                        initialTab = if (fromLink) Tab.SETTINGS else Tab.HOME,
                        // every scan (IP test and the gamer bar): our core checks the best ones in the app itself, no VPN needed
                        onScan = { job, list -> scan(job, list) },
                        onForget = {
                            lifecycleScope.launch { Engine.remakeAccount(applicationContext, options.transport) }
                        },
                        onReserve = { fromReserve() },
                    )
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        zeroTrustLink(intent)
    }

    /** True when [intent] is the com.cloudflare.warp:// link of a Zero Trust enrolment; joins with it. */
    private fun zeroTrustLink(intent: Intent?): Boolean {
        val link = intent?.data?.takeIf { it.scheme == "com.cloudflare.warp" } ?: return false
        ZeroTrust.join(applicationContext, link.toString())
        return true
    }

    private fun toggle() {
        val s = Engine.state.value
        when (s.phase) {
            Phase.RUNNING, Phase.CONNECTING -> WarpService.stop(this)
            Phase.STOPPING -> Unit
            else -> {
                withVpn { start() }
            }
        }
    }

    /**
     * Starts [job]. With a connection up («قطع اتصال و شروع اسکن» was tapped) the tunnel goes down
     * first, and the scan waits until it has (at most 15 s), so it measures the network itself.
     */
    private fun scan(job: ScanJob, list: List<String>?) {
        val s = Engine.state.value
        if (s.phase == Phase.ERROR) Engine.clearError()
        if (s.phase != Phase.RUNNING && s.phase != Phase.CONNECTING) {
            IpTest.start(applicationContext, job, list)
            return
        }
        WarpService.stop(this)
        lifecycleScope.launch {
            withTimeoutOrNull(15_000) { Engine.state.first { it.phase == Phase.IDLE || it.phase == Phase.ERROR } }
            IpTest.start(applicationContext, job, list)
        }
    }

    /**
     * «اتصال از مخزن ذخیره»: connect from the reserve pool of the current mode's list, no scan (a
     * running connection goes down first).
     */
    private fun fromReserve() {
        val s = Engine.state.value
        if (s.phase == Phase.RUNNING || s.phase == Phase.CONNECTING || s.phase == Phase.STOPPING) return
        withVpn {
            val o = Prefs.options(this)
            if (o.gamer) WarpService.startGame(this, null, reserve = true)
            else WarpService.start(this, reserve = true)
        }
    }

    private fun withVpn(then: () -> Unit) {
        val ask = VpnService.prepare(this)
        if (ask != null) { afterVpn = then; askVpn.launch(ask) } else then()
    }

    /** The mode picked on the home screen decides the engine: the core (normal) or straight WireGuard (gamer). */
    private fun start() {
        val o = Prefs.options(this)
        if (o.gamer) startGame(o, null) else WarpService.start(this)
    }

    /** Gamer mode on our core; when the core did not load, WarpService says so plainly. */
    private fun startGame(o: cafe.kankipro.warp.core.Options, endpoint: String?) {
        WarpService.startGame(this, endpoint)
    }
}
