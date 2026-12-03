package cafe.kankipro.warp.core

import android.content.Context
import java.io.File

/**
 * The scans of every tunnel, each over its own pool (EndpointPools) and in two stages (Scanner):
 *  - WireGuard / Amnezia: stage 1 one handshake of the account each (400 ms), stage 2 five more;
 *    only an answer that decrypts with the account's keys counts.
 *  - MASQUE over QUIC (H3): stage 1 and 2 a QUIC version-negotiation round trip; then the core
 *    opens the real MASQUE tunnel with the account's certificate to each of the best, and only those
 *    that carry a request are kept.
 *  - MASQUE over TLS (H2): stage 1 a TCP connect, stage 2 a TLS handshake with the account's
 *    certificate (server key pinned) plus five connect round trips.
 * The data centre of each comes from Cloudflare's /cdn-cgi/trace through a real tunnel to it.
 */
object EndpointScan {
    data class Progress(val stage: Int, val done: Int, val total: Int, val found: Int)

    /** The loopback port of the core during a scan's check (the connection's own is Options.port). */
    const val CHECK_PORT = 1829

    /** The endpoint_v4 an identity file names (assigned_endpoint), "" when none. */
    fun seedOf(f: File): String = runCatching {
        f.readLines().firstOrNull { it.trim().startsWith("assigned_endpoint") }
            ?.substringAfter('=')?.trim()?.removeSurrounding("\"")?.substringBefore(':').orEmpty()
    }.getOrDefault("")

    fun masqueFile(ctx: Context): File = File(File(ctx.filesDir, "warp"), "identity-masque.toml")

    /** Stage 1 and 2 of a WireGuard scan with [id]'s keys; [disguise] sends the Amnezia junk with each handshake. */
    suspend fun wireguard(id: WarpWg, route: Route, disguise: Boolean, fast: Boolean, onProgress: (Progress) -> Unit): List<WgScan.Hit> {
        val b = Scanner.budget(fast, route, Proto.WG)
        val list = EndpointPools.stratified(route, Proto.WG, b.wide, id.assigned)
        val first = Scanner.stage1(list, onEach = { d, f -> onProgress(Progress(1, d, list.size, f)) }) { ep ->
            Scanner.wgHandshake(id.config(ep, disguise), ep, Scanner.STAGE1_TIMEOUT_MS)
        }
        val best = pickForStage2(first, b.keep)
        return Scanner.stage2(best, onEach = { d -> onProgress(Progress(2, d, best.size, 0)) }) { ep ->
            Scanner.wgHandshake(id.config(ep, disguise), ep, 1000)
        }.map { it.copy(proto = Proto.WG, zt = route == Route.ZERO_TRUST) }
    }

    /** Stage 1 and 2 of a MASQUE-over-QUIC scan: version-negotiation round trips. */
    suspend fun quic(route: Route, fast: Boolean, seed: String, onProgress: (Progress) -> Unit): List<WgScan.Hit> {
        val b = Scanner.budget(fast, route, Proto.H3)
        val list = EndpointPools.stratified(route, Proto.H3, b.wide, seed)
        val first = Scanner.stage1(list, onEach = { d, f -> onProgress(Progress(1, d, list.size, f)) }) { ep ->
            Scanner.quicProbe(ep, Scanner.STAGE1_TIMEOUT_MS)
        }
        val best = pickForStage2(first, b.keep)
        return Scanner.stage2(best, onEach = { d -> onProgress(Progress(2, d, best.size, 0)) }) { ep ->
            Scanner.quicProbe(ep, 1000)
        }.map { it.copy(proto = Proto.H3, zt = route == Route.ZERO_TRUST) }
    }

    /**
     * Stage 1 and 2 of a MASQUE-over-TLS scan: TCP first, then for the best a TLS handshake with
     * [cert] (one that fails it is dropped) and five connect round trips.
     */
    suspend fun tls(route: Route, fast: Boolean, seed: String, cert: Scanner.ClientCert, onProgress: (Progress) -> Unit): List<WgScan.Hit> {
        val b = Scanner.budget(fast, route, Proto.H2)
        val list = EndpointPools.stratified(route, Proto.H2, b.wide, seed)
        val first = Scanner.stage1(list, onEach = { d, f -> onProgress(Progress(1, d, list.size, f)) }) { ep ->
            Scanner.tcpConnect(ep, Scanner.STAGE1_TIMEOUT_MS)
        }
        val best = pickForStage2(first, b.keep)
        val passed = Scanner.stage1(best, workers = 8, onEach = { d, _ -> onProgress(Progress(2, d, best.size * 2, 0)) }) { ep ->
            Scanner.masqueTls(ep, cert, 2500)
        }.keys.toList()
        return Scanner.stage2(passed, onEach = { d -> onProgress(Progress(2, best.size + d, best.size * 2, 0)) }) { ep ->
            Scanner.tcpConnect(ep, 1000)
        }.map { it.copy(proto = Proto.H2, zt = route == Route.ZERO_TRUST) }
    }

    /** The fastest of stage 1, with the fastest of every /24 among them so each subnet gets its turn. */
    fun pickForStage2(first: Map<String, Int>, keep: Int): List<String> {
        val sorted = first.entries.sortedWith(compareBy({ it.value }, { it.key })).map { it.key }
        val perSubnet = sorted.groupBy { it.substringBeforeLast(':').substringBeforeLast('.') }.values.map { it.first() }
        return (perSubnet + sorted).distinct().take(keep)
    }

    /**
     * Opens the real tunnel of [t] through the core to each hit, at most [max], best first: a hit whose
     * tunnel carried a request gets the data centre and country of the answer. With [onlyVerified] the
     * others are dropped (MASQUE, where stage 2 alone does not prove the account); otherwise they stay
     * with the city of their /24's checked one, when there is one (anycast is routed per range).
     */
    suspend fun throughCore(
        ctx: Context, t: Transport, hits: List<WgScan.Hit>, team: String, max: Int, onlyVerified: Boolean,
        onProgress: (Progress) -> Unit,
    ): List<WgScan.Hit> {
        if (hits.isEmpty()) return hits
        val range = { h: WgScan.Hit -> h.endpoint.substringBeforeLast(':').substringBeforeLast('.') }
        val heads = if (onlyVerified) hits.take(max) else hits.groupBy(range).values.map { it.first() }.take(max)
        val base = Prefs.options(ctx).copy(
            transport = t, port = CHECK_PORT, autoFallback = false, fragment = true, iran = false, team = team,
            scan = Scan.TURBO, gamer = false,
        )
        val seen = HashMap<String, Probe.Egress>()
        for ((n, h) in heads.withIndex()) {
            onProgress(Progress(3, n, heads.size, seen.size))
            val e = Engine.coreCheck(ctx, base.copy(pins = mapOf(t to h.endpoint)), 20_000) ?: continue
            Engine.note("scan ${t.title}${if (team.isNotEmpty()) " (Zero Trust)" else ""}: ${h.endpoint} → ${e.colo} ${e.loc}")
            seen[h.endpoint] = e
        }
        onProgress(Progress(3, heads.size, heads.size, seen.size))
        val byRange = seen.entries.associate { (ep, e) -> ep.substringBeforeLast(':').substringBeforeLast('.') to e }
        return hits.mapNotNull { h ->
            val e = seen[h.endpoint] ?: if (onlyVerified) null else byRange[range(h)]
            if (e == null) (if (onlyVerified) null else h) else h.copy(colo = e.colo.uppercase(), loc = e.loc.uppercase())
        }
    }

    /**
     * The normal mode's scan of [t] on the personal account: stages 1 and 2, the city through the core,
     * saved as this network's list of the transport's category. The ranked, verified hits.
     */
    suspend fun normal(ctx: Context, t: Transport, fast: Boolean, onProgress: (Progress) -> Unit): Result<List<WgScan.Hit>> {
        val proto = Proto.of(t) ?: return Result.failure(IllegalArgumentException("${t.title} اسکن ندارد"))
        val reg = if (proto == Proto.WG) Transport.WIREGUARD else Transport.MASQUE_H3
        Engine.register(ctx, reg)?.let { return Result.failure(IllegalStateException("اکانت ساخته نشد: $it")) }
        val checks = if (fast) 2 else 4
        val hits = when (proto) {
            Proto.WG -> {
                val id = WarpWg.load(ctx) ?: return Result.failure(IllegalStateException("اکانت WireGuard پیدا نشد"))
                val found = wireguard(id, Route.PERSONAL, t == Transport.AMNEZIA, fast, onProgress)
                throughCore(ctx, t, found, "", checks, onlyVerified = false, onProgress = onProgress)
            }
            Proto.H3 -> {
                val found = quic(Route.PERSONAL, fast, seedOf(masqueFile(ctx)), onProgress)
                throughCore(ctx, t, found, "", if (fast) 3 else 6, onlyVerified = true, onProgress = onProgress)
            }
            Proto.H2 -> {
                val file = masqueFile(ctx)
                val cert = runCatching { Scanner.clientCert(file.readText()) }.getOrNull()
                    ?: return Result.failure(IllegalStateException("گواهی MASQUE اکانت پیدا نشد"))
                val found = tls(Route.PERSONAL, fast, seedOf(file), cert, onProgress)
                throughCore(ctx, t, found, "", checks, onlyVerified = false, onProgress = onProgress)
            }
        }
        val cat = Category.normal(t)!!
        val saved = EndpointStore.of(ctx).save(cat, NetKind.of(ctx), hits)
        Engine.note("scan ${t.title}: ${hits.size} verified, kept ${minOf(hits.size, EndpointStore.MAX)} in ${cat.key}")
        return Result.success(if (hits.isEmpty()) emptyList() else saved)
    }
}
