package cafe.kankipro.warp.core

import kotlin.math.ceil
import kotlin.math.roundToInt

/**
 * The progress bar of a scan: how far it is over all three stages and about how long is left.
 * Each stage is weighed by how long it takes at the scan's own pace (Scanner): stage 1 one probe
 * per target at [Scanner.RATE_PER_S], stage 2 [Scanner.ROUNDS] rounds of the shortlist at its own
 * pace (WireGuard [Scanner.WG_STAGE2_RATE] a second with rounds never shorter than
 * [Scanner.ROUND_GAP_MS]; MASQUE [Scanner.MASQUE_STAGE2_RATE] handshakes a second with rounds never
 * shorter than [Scanner.MASQUE_ROUND_GAP_MS]), stage 3 one real tunnel of our core per gateway to check. Once a stage has done [MEASURED_AFTER] steps, its own measured speed replaces the plan for
 * the rest of it (a network where most of the pool is silent is slower than the pacer allows).
 */
object ScanEta {
    /** What the scan will do: stage 1's targets, stage 2's candidates and rounds, stage 3's core checks. */
    data class Plan(val probes: Int, val candidates: Int, val rounds: Int = Scanner.ROUNDS, val verify: Int = 0, val masque: Boolean = false)

    /** A core check that worked takes a few seconds; one that does not, up to its timeout. */
    const val VERIFY_S = 5.0
    const val MEASURED_AFTER = 8

    private val TIMEOUT_S = Scanner.PROBE_TIMEOUT_MS / 1000.0

    /** The planned seconds of stages 1, 2 and 3. */
    fun stageSeconds(p: Plan): DoubleArray {
        val s1 = if (p.probes > 0) p.probes / Scanner.RATE_PER_S + TIMEOUT_S else 0.0
        val rate2 = if (p.masque) Scanner.MASQUE_STAGE2_RATE else Scanner.WG_STAGE2_RATE
        val gap = (if (p.masque) Scanner.MASQUE_ROUND_GAP_MS else Scanner.ROUND_GAP_MS) / 1000.0
        val wait = if (p.masque) Scanner.MASQUE_STAGE2_WAIT_MS / 1000.0 else TIMEOUT_S
        val s2 = if (p.candidates > 0 && p.rounds > 0) {
            val round = maxOf(p.candidates / rate2 + wait, gap)
            (p.rounds - 1) * round + p.candidates / rate2 + wait
        } else 0.0
        val s3 = p.verify * VERIFY_S
        return doubleArrayOf(s1, s2, s3)
    }

    private fun frac(done: Int, total: Int): Double = if (total <= 0) 0.0 else (done.toDouble() / total).coerceIn(0.0, 1.0)

    /** How far the whole scan is (0..1): the stages before [stage] (1..3) done, [stage] at done/total. */
    fun progress(p: Plan, stage: Int, done: Int, total: Int): Float {
        val s = stageSeconds(p)
        val all = s.sum()
        if (all <= 0) return 0f
        val i = (stage - 1).coerceIn(0, 2)
        val before = (0 until i).sumOf { s[it] }
        return ((before + s[i] * frac(done, total)) / all).toFloat().coerceIn(0f, 1f)
    }

    /**
     * Seconds left: the rest of [stage] (at its measured speed once [MEASURED_AFTER] steps are done in
     * [elapsedMs], else at the plan's), plus the planned time of the stages after it.
     */
    fun secondsLeft(p: Plan, stage: Int, done: Int, total: Int, elapsedMs: Long): Int {
        val s = stageSeconds(p)
        val i = (stage - 1).coerceIn(0, 2)
        val left = (total - done).coerceAtLeast(0)
        val current = if (done >= MEASURED_AFTER && elapsedMs > 0) left * (elapsedMs / 1000.0 / done)
        else s[i] * (1 - frac(done, total))
        val after = (i + 1..2).sumOf { s[it] }
        return ceil(current + after).roundToInt().coerceAtLeast(0)
    }

    /** «01:40»: minutes and seconds (the screen turns the digits Persian). */
    fun clock(seconds: Int): String {
        val s = seconds.coerceAtLeast(0)
        return "%02d:%02d".format(s / 60, s % 60)
    }
}
