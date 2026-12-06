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
import androidx.activity.SystemBarStyle
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withTimeoutOrNull
import cafe.kankipro.warp.core.ScanJob
import cafe.kankipro.warp.core.CrashLog
import cafe.kankipro.warp.core.Engine
import cafe.kankipro.warp.core.IpTest
import cafe.kankipro.warp.core.Phase
import cafe.kankipro.warp.core.Prefs
import cafe.kankipro.warp.service.WarpService
import cafe.kankipro.warp.ui.App
import cafe.kankipro.warp.ui.JoinDialog
import cafe.kankipro.warp.ui.K
import cafe.kankipro.warp.ui.KankiTheme

class MainActivity : ComponentActivity() {
    /** What to do once Android grants the VPN. */
    private var afterVpn: () -> Unit = { start() }
    private val askVpn = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if (VpnService.prepare(this) == null) afterVpn()
    }
    private val askNotify = registerForActivityResult(ActivityResultContracts.RequestPermission()) {}
    /** A Zero Trust enrolment link waiting for the user's yes (never joined without it). */
    private var pendingLink by mutableStateOf<ZeroTrust.Link?>(null)
    /** Grows each time a link asks for the settings tab (a link may come while the app is open). */
    private var settingsAsked by mutableIntStateOf(0)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // first: a crash from here on is on disk, and the last one (if any) is on the «گزارش» screen
        CrashLog.install(applicationContext)
        // edge to edge: the halo runs under both bars, both transparent with light icons
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(android.graphics.Color.TRANSPARENT),
            navigationBarStyle = SystemBarStyle.dark(android.graphics.Color.TRANSPARENT),
        )
        if (Build.VERSION.SDK_INT >= 33) askNotify.launch(Manifest.permission.POST_NOTIFICATIONS)
        var options by mutableStateOf(Prefs.options(this))
        // opened from Cloudflare's Zero Trust enrolment link: the settings tab, and a yes before joining
        val fromLink = zeroTrustLink(intent)
        // every protocol's WARP account now, not when connecting (files and the network: off the main thread)
        lifecycleScope.launch(Dispatchers.IO) { Engine.prepareAll(applicationContext) }
        setContent {
            KankiTheme {
                // the screens keep clear of the bars themselves (App), so the background reaches the edges
                Box(Modifier.fillMaxSize().background(K.night)) {
                    App(
                        options = options,
                        onOptions = {
                            // another protocol or Z-Core: the last error was not about this one
                            if (Engine.scopeChanged(options, it)) { Engine.clearError(); ZeroTrust.clearError() }
                            options = it; Prefs.save(this@MainActivity, it)
                        },
                        onToggle = { toggle() },
                        initialTab = if (fromLink) Tab.SETTINGS else Tab.HOME,
                        // every scan: our core checks the best ones in the app itself, no VPN needed
                        onScan = { job, list -> scan(job, list) },
                        onForget = {
                            lifecycleScope.launch(Dispatchers.IO) { Engine.remakeAccount(applicationContext, options.transport) }
                        },
                        onReserve = { fromReserve() },
                        onConnectNow = { connectNow() },
                        settingsAsked = settingsAsked,
                    )
                    pendingLink?.let { link ->
                        JoinDialog(link.team, onJoin = {
                            pendingLink = null
                            ZeroTrust.join(applicationContext, link.raw)
                        }, onCancel = {
                            pendingLink = null
                            Engine.note("zero trust: joining team ${link.team} was cancelled")
                        })
                    }
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        if (zeroTrustLink(intent)) settingsAsked++
    }

    /**
     * True when [intent] is the com.cloudflare.warp:// link of a Zero Trust enrolment. Any app or page
     * can open such a link, so it only asks: the user confirms the team before this phone joins it.
     */
    private fun zeroTrustLink(intent: Intent?): Boolean {
        val link = ZeroTrust.link(intent?.data?.toString()) ?: return false
        pendingLink = link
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
        if (Engine.state.value.phase == Phase.STOPPING) return
        if (Engine.state.value.phase == Phase.ERROR) Engine.clearError()
        withVpn { WarpService.start(this, reserve = true, restart = true) }
    }

    /** A server picked or added by hand: connect to it now (a running connection is dropped first). */
    private fun connectNow() {
        if (Engine.state.value.phase == Phase.ERROR) Engine.clearError()
        withVpn { WarpService.start(this, restart = true) }
    }

    private fun withVpn(then: () -> Unit) {
        val ask = VpnService.prepare(this)
        if (ask != null) { afterVpn = then; askVpn.launch(ask) } else then()
    }

    private fun start() = WarpService.start(this)
}
