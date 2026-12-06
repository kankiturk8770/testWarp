package cafe.kankipro.warp.core

/** One gateway of a list, as a scan (Scanner, IpTest) measured it. */
object WgScan {
    data class Hit(
        val endpoint: String,
        val pingMs: Int,
        val jitterMs: Int,
        val lossPct: Int,
        /** The Cloudflare data centre a short real connection came out of (FRA, IST, …); blank until checked. */
        val colo: String = "",
        /** A short real tunnel of our core carried a request through this gateway. */
        val verified: Boolean = false,
        /** What found it: WG, AWG, H3, H2, with «Z·» in front for the Zero Trust route. */
        val tag: String = "",
        /** How many probes the loss figure comes from: a scan's rounds, 1 for a gateway known only from a real connection, 0 when never probed. */
        val samples: Int = Scanner.SAMPLES,
    ) {
        /** Whether [lossPct] is a measurement (several samples), not just «it connected once». */
        val lossMeasured: Boolean get() = samples > 1

        /** Added by hand from a pasted list and never probed: no ping, no loss is claimed for it. */
        val unmeasured: Boolean get() = samples == 0

        val country: String get() = Colos.country(colo)
    }
}
