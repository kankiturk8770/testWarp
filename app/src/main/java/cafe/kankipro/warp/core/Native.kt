package cafe.kankipro.warp.core

/** JNI functions of libkwarp.so (src/main/cpp/bridge.c): Aether + hev, and our own core libkanki.so. */
object Native {
    private var loaded: Boolean? = null
    var loadError: String? = null
        private set

    /** Loads the bridge and, through it, libaether.so and libhev-socks5-tunnel.so. */
    @Synchronized
    fun ensure(): Boolean {
        loaded?.let { return it }
        val ok = try {
            System.loadLibrary("kwarp")
            bridge = true
            loadError = nativeLoad()
            loadError == null
        } catch (t: Throwable) {
            loadError = t.message ?: t.javaClass.simpleName
            false
        }
        loaded = ok
        return ok
    }

    private var bridge: Boolean? = null
    private var kanki: Boolean? = null
    var kankiError: String? = null
        private set

    /** True once our core (a Go runtime) is in this process: then no second Go library may load. */
    val kankiLoaded: Boolean get() = kanki == true

    /** Loads the bridge and, through it, our own core libkanki.so (on its own: Aether is not needed). */
    @Synchronized
    fun kankiEnsure(): Boolean {
        kanki?.let { return it }
        val ok = try {
            if (bridge == null) bridge = runCatching { System.loadLibrary("kwarp"); true }.getOrElse { false }
            if (bridge != true) { kankiError = "libkwarp.so"; false } else {
                kankiError = kankiLoad()
                kankiError == null
            }
        } catch (t: Throwable) {
            kankiError = t.message ?: t.javaClass.simpleName
            false
        }
        kanki = ok
        return ok
    }

    @JvmStatic private external fun nativeLoad(): String?
    @JvmStatic private external fun kankiLoad(): String?
    @JvmStatic external fun kankiVersion(): String?
    /** Starts a session from its JSON config; {"ok":true} or {"ok":false,"error":…}. */
    @JvmStatic external fun kankiStart(configJson: String): String?
    /** Makes one WARP account (blocks until Cloudflare answers). */
    @JvmStatic external fun kankiRegister(requestJson: String): String?
    @JvmStatic external fun kankiStatus(): String?
    @JvmStatic external fun kankiStop()
    @JvmStatic external fun kankiLog(): String?
    /** Gateways of one kind that answer from this network (blocks for the scan's budget). */
    @JvmStatic external fun kankiScan(requestJson: String): String?
    @JvmStatic external fun kankiScanCancel()
    /** The old core's account files turned into ours. */
    @JvmStatic external fun kankiImport(requestJson: String): String?
    /** A short tunnel to one gateway and one request through it: where it comes out. */
    @JvmStatic external fun kankiProbe(requestJson: String): String?
    @JvmStatic external fun coreVersion(): String?
    @JvmStatic external fun coreStart(argsJson: String): String
    @JvmStatic external fun jobPoll(id: Long): String?
    @JvmStatic external fun jobCancel(id: Long): String?
    @JvmStatic external fun jobFree(id: Long): String?
    @JvmStatic external fun hevRun(configPath: String, tunFd: Int): Int
    @JvmStatic external fun hevStop()
    /** tx packets, tx bytes, rx packets, rx bytes. */
    @JvmStatic external fun hevStats(): LongArray?
    @JvmStatic external fun drainLog(): String?
}
