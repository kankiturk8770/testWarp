package cafe.kankipro.warp.core

/** JNI functions of libkwarp.so (src/main/cpp/bridge.c): our own core libkanki.so, loaded through it. */
object Native {
    private var bridge: Boolean? = null
    private var kanki: Boolean? = null
    var kankiError: String? = null
        private set

    /** Loads the bridge and, through it, our own core libkanki.so. */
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
    /** How far the running scan is (polled while [kankiScan] blocks); null when the core cannot say. */
    @JvmStatic external fun kankiScanProgress(): String?
    /** The old core's account files turned into ours. */
    @JvmStatic external fun kankiImport(requestJson: String): String?
    /** A short tunnel to one gateway and one request through it: where it comes out. */
    @JvmStatic external fun kankiProbe(requestJson: String): String?
    /** Reads (and tries) a config of the user's for the exit's country; null when the core cannot. */
    @JvmStatic external fun kankiHelper(requestJson: String): String?
    /** Makes the Go runtime also write a crash it cannot recover from to [path]; null when the core cannot. */
    @JvmStatic external fun kankiCrashFile(path: String): String?
    /** What the process wrote to stderr since the last call (a Go panic lands there). */
    @JvmStatic external fun drainLog(): String?
}
