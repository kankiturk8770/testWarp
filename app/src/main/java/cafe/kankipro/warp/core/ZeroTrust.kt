package cafe.kankipro.warp.core

import android.content.Context
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File
import java.util.Base64

/**
 * Cloudflare Zero Trust for Z-Core, with no browser and no server of ours:
 *  - an activation code (KZ1-…) carries the team, a service token's Client ID and Secret; our core
 *    asks the team's /warp page with the token's two Access headers (a «Service Auth» enrolment rule
 *    lets it in) and gets the enrolment token, a fresh one for each device;
 *  - or, for the team's admin, the old way: the com.cloudflare.warp://…/auth?token=… link (or the
 *    token) the team's sign-in page ends on in a browser.
 * Either way the core registers both of the team's devices at once: WireGuard (team-<team>.json,
 * 162.159.193.x) and MASQUE with its own P-256 certificate (team-<team>-masque.json, 162.159.197.x).
 * If the team had WireGuard only (before 0.18.0), «تکمیل گواهی Masque تیم» adds the MASQUE one.
 * Removing deletes the team's files and the saved code; personal WARP is never touched.
 */
object ZeroTrust {
    enum class Step { OFF, WORKING, ON }

    data class State(
        val step: Step = Step.OFF,
        val team: String = "",
        /** The team's MASQUE device is there (Z over Masque H3 possible). */
        val masque: Boolean = false,
        val message: String = "",
        /** The short error code («INVALID_Z_CODE», «TEAM_AUTH_REJECTED», …), "" for none. */
        val error: String = "",
    )

    /** A decoded activation code. */
    data class Invite(val team: String, val clientId: String, val secret: String)

    /**
     * Who registers the team's devices: our core ([Kanki.registerTeam]). A test puts a stand-in here
     * that answers as the core would (or throws), to walk the whole activation without a phone.
     */
    fun interface Registrar {
        suspend fun register(
            ctx: Context, team: String, wg: Boolean, masque: Boolean, token: String, serviceId: String, serviceSecret: String,
        ): Kanki.TeamReply
    }

    @Volatile internal var registrar = Registrar { ctx, team, wg, masque, token, id, secret ->
        Kanki.registerTeam(ctx, team, wg, masque, token = token, serviceId = id, serviceSecret = secret)
    }

    // the last lock: anything the activation lets slip lands here, in the log and on the popup, not in a crash
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO + CoroutineExceptionHandler { _, t ->
        CrashLog.error("zero trust (uncaught)", t)
        _state.value = _state.value.copy(step = if (_state.value.step == Step.WORKING) Step.OFF else _state.value.step, error = Err.APP_ERROR)
    })
    @Volatile private var job: Job? = null
    private val _state = MutableStateFlow(State())
    val state: StateFlow<State> = _state

    private fun sp(ctx: Context) = ctx.getSharedPreferences("kwarp", Context.MODE_PRIVATE)

    // ------------------------------------------------------------ the KZ1 code (pure, tested)

    const val PREFIX = "KZ1-"
    private val TEAM = Regex("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
    private val CLIENT_ID = Regex("^[A-Za-z0-9._-]{8,128}$")
    private val SECRET = Regex("^[A-Za-z0-9._~+/=-]{16,256}$")

    /** The team name as Access names its host: lower case, without https:// or .cloudflareaccess.com. */
    fun normalize(raw: String): String = raw.trim().lowercase()
        .removePrefix("https://").removePrefix("http://").removePrefix("com.cloudflare.warp://")
        .substringBefore('/').substringBefore('?')
        .removeSuffix(".cloudflareaccess.com").trim('.')

    /** «KZ1-» and base64url (no padding) of «team|client_id|client_secret» in UTF-8. */
    fun encodeInvite(team: String, clientId: String, secret: String): String {
        val i = Invite(normalize(team), clientId.trim(), secret.trim())
        require(valid(i)) { "team, client id or secret is not well formed" }
        return PREFIX + Base64.getUrlEncoder().withoutPadding().encodeToString("${i.team}|${i.clientId}|${i.secret}".toByteArray(Charsets.UTF_8))
    }

    /**
     * The code a user pasted: «KZ1-…» (spaces, line breaks and padding forgiven) or the plain
     * «team|client_id|client_secret». Null when it is neither, or a part is not well formed.
     */
    fun decodeInvite(raw: String): Invite? {
        val text = raw.trim()
        val plain = if (text.startsWith(PREFIX, ignoreCase = true)) {
            val body = text.substring(PREFIX.length).filterNot { it.isWhitespace() }.trimEnd('=')
            if (body.isEmpty() || !body.all { it.isLetterOrDigit() || it == '-' || it == '_' }) return null
            runCatching { String(Base64.getUrlDecoder().decode(body), Charsets.UTF_8) }.getOrNull() ?: return null
        } else text
        val parts = plain.trim().split('|')
        if (parts.size != 3) return null
        val i = Invite(normalize(parts[0]), parts[1].trim(), parts[2].trim())
        return i.takeIf { valid(it) }
    }

    fun valid(i: Invite): Boolean = TEAM.matches(i.team) && CLIENT_ID.matches(i.clientId) && SECRET.matches(i.secret)

    /** (team, token) from a pasted link or token; team is "" when neither says it. */
    /** An enrolment link (com.cloudflare.warp://…) and the team it would join. */
    data class Link(val raw: String, val team: String)

    /** The enrolment link in [uri], or null when it is none (another scheme, or no team in it). Pure, tested. */
    fun link(uri: String?): Link? {
        val raw = uri?.trim()?.takeIf { it.startsWith("com.cloudflare.warp:", ignoreCase = true) } ?: return null
        val team = parse(raw).first.takeIf { it.isNotEmpty() } ?: return null
        return Link(raw, team)
    }

    /** The question asked before joining from a link. */
    fun joinQuestion(team: String): String = "تأیید عضویت در تیم $team"

    fun parse(raw: String): Pair<String, String> {
        val text = raw.trim()
        val token = Regex("token=([A-Za-z0-9_\\-.]+)").find(text)?.groupValues?.get(1)
            ?: Regex("[A-Za-z0-9_\\-]+\\.[A-Za-z0-9_\\-]+\\.[A-Za-z0-9_\\-]+").find(text)?.value
            ?: ""
        val fromLink = Regex("([a-z0-9-]+)\\.cloudflareaccess\\.com", RegexOption.IGNORE_CASE).find(text)?.groupValues?.get(1)
        val team = fromLink ?: issuer(token)
        return normalize(team.orEmpty()) to token
    }

    /** The team of a Cloudflare Access token: its «iss» is https://<team>.cloudflareaccess.com. */
    private fun issuer(jwt: String): String? = runCatching {
        val body = jwt.split('.')[1]
        val json = JSONObject(String(Base64.getUrlDecoder().decode(body.padEnd((body.length + 3) / 4 * 4, '='))))
        json.optString("iss").takeIf { "cloudflareaccess.com" in it }
    }.getOrNull()

    // ------------------------------------------------------------ the team's files

    fun wgName(team: String) = "team-$team.json"
    fun masqueName(team: String) = "team-$team-masque.json"

    /** The team's WireGuard account: ours, else the old core's file. */
    fun identityFile(ctx: Context, team: String): File {
        val ours = File(Kanki.dir(ctx), wgName(team))
        val old = File(File(ctx.filesDir, "warp"), "identity-team-$team.toml")
        return if (!ours.isFile && old.isFile) old else ours
    }

    /** The saved team whose WireGuard identity is really there, or null. */
    fun team(ctx: Context): String? = sp(ctx).getString("zt_team", null)
        ?.takeIf { it.isNotBlank() && identityFile(ctx, it).isFile }

    /** The team's MASQUE account file (team-<team>-masque.json), or null when the team has none. */
    fun masqueFile(ctx: Context): File? = team(ctx)?.let { t ->
        listOf(File(Kanki.dir(ctx), masqueName(t)), File(Kanki.dir(ctx), "team-masque-$t.json"))
            .firstOrNull { Kanki.account(it) != null }
    }

    fun identity(ctx: Context): WarpWg? = team(ctx)?.let { WarpWg.load(identityFile(ctx, it)) }

    /** Whether the saved code (service token) is here, so the MASQUE device can be added with no paste. */
    fun hasServiceToken(ctx: Context): Boolean = savedInvite(ctx) != null

    fun savedInvite(ctx: Context): Invite? {
        val p = sp(ctx)
        val t = p.getString("zt_team", null) ?: return null
        val id = p.getString("zt_sid", null) ?: return null
        val s = secret(ctx) ?: return null
        return Invite(t, id, s).takeIf { valid(it) }
    }

    /**
     * The service token's secret, sealed on disk (SecretBox). A secret 0.19.0 saved in the clear is
     * sealed once on first read, and the clear copy is gone; one that cannot be sealed is dropped.
     */
    private fun secret(ctx: Context): String? {
        val p = sp(ctx)
        val stored = p.getString("zt_secret", null) ?: return null
        if (SecretBox.isSealed(stored)) return SecretBox.open(stored)
        val sealed = SecretBox.seal(stored)
        if (sealed != null) p.edit().putString("zt_secret", sealed).apply() else p.edit().remove("zt_secret").apply()
        Engine.note("zero trust: the saved service token ${if (sealed != null) "is now sealed with the phone's keystore" else "could not be sealed and was dropped"}")
        return stored
    }

    fun refresh(ctx: Context) {
        if (_state.value.step == Step.WORKING) return
        _state.value = team(ctx)?.let { State(Step.ON, team = it, masque = masqueFile(ctx) != null) } ?: State()
    }

    // ------------------------------------------------------------ joining

    /**
     * Activates «مسیر Z» with a code (KZ1-… or team|id|secret): both devices of the team. [onDone]
     * runs on success (the popup closes and Z-Core turns on).
     */
    fun activate(ctx: Context, code: String, onDone: (() -> Unit)? = null) = guard("activate") {
        val inv = decodeInvite(code)
        if (inv == null) {
            Engine.note("zero trust: the activation code is not KZ1-… or team|client_id|client_secret (${code.trim().length} characters)")
            _state.value = State(error = Err.INVALID_Z_CODE)
            return@guard
        }
        run(ctx, inv.team, "ثبت دستگاه‌های تیم ${inv.team}…", onDone, keep = inv) { masque ->
            registrar.register(ctx, inv.team, true, masque, "", inv.clientId, inv.secret)
        }
    }

    /** Joins with a pasted browser link or token (or the link that opened the app): both devices with that token. */
    fun join(ctx: Context, raw: String, onDone: (() -> Unit)? = null) = guard("join") {
        val (team, token) = parse(raw)
        if (token.length < 32 || team.isEmpty()) {
            Engine.note("zero trust: no token${if (team.isEmpty()) " and no team" else ""} in what was pasted; the whole com.cloudflare.warp://… link is needed")
            _state.value = State(error = Err.INVALID_Z_CODE)
            return@guard
        }
        run(ctx, team, "ثبت دستگاه‌های تیم $team…", onDone, keep = null) { masque ->
            registrar.register(ctx, team, true, masque, token, "", "")
        }
    }

    /**
     * «تکمیل گواهی Masque تیم»: only the team's MASQUE device, with the saved code, or with a fresh
     * browser token ([raw]) when the team was joined that way.
     */
    fun completeMasque(ctx: Context, raw: String = "", onDone: (() -> Unit)? = null) = guard("complete MASQUE") {
        val team = team(ctx) ?: run { _state.value = State(error = Err.Z_NOT_ACTIVE); return@guard }
        val inv = savedInvite(ctx)
        val (t2, token) = if (inv == null) parse(raw) else ("" to "")
        if (inv == null && (token.length < 32 || (t2.isNotEmpty() && t2 != team))) {
            Engine.note("zero trust: completing the MASQUE certificate needs a fresh token of team $team (no saved code)")
            _state.value = State(Step.ON, team, masque = false, error = Err.INVALID_Z_CODE)
            return@guard
        }
        run(ctx, team, "ساخت گواهی MASQUE تیم $team…", onDone, keep = null, onlyMasque = true) { _ ->
            if (inv != null) registrar.register(ctx, team, false, true, "", inv.clientId, inv.secret)
            else registrar.register(ctx, team, false, true, token, "", "")
        }
    }

    /** A tap that throws leaves an error on the popup and the whole stack in the log, never a crash. */
    private inline fun guard(where: String, body: () -> Unit) {
        try {
            body()
        } catch (t: Throwable) {
            CrashLog.error("zero trust: $where", t)
            _state.value = State(error = Err.APP_ERROR)
        }
    }

    private fun run(
        ctx: Context, team: String, message: String, onDone: (() -> Unit)?, keep: Invite?, onlyMasque: Boolean = false,
        reg: suspend (masque: Boolean) -> Kanki.TeamReply,
    ) {
        job?.cancel()
        val had = runCatching { masqueFile(ctx) != null && team(ctx) == team }.getOrDefault(false)
        _state.value = State(Step.WORKING, team, masque = had, message = message)
        job = scope.launch {
            val ok = try {
                finish(ctx, team, keep, onlyMasque, had, reg(true))
            } catch (c: CancellationException) {
                throw c
            } catch (t: Throwable) {
                // the popup stays open with the code; the whole stack and the core's last lines are in «گزارش» and on disk
                CrashLog.error("zero trust: $team activation", t)
                runCatching { Engine.pumpLog() }
                _state.value = if (onlyMasque) State(Step.ON, team, had, error = Err.APP_ERROR) else State(team = team, error = Err.APP_ERROR)
                false
            }
            if (ok && onDone != null) withContext(Dispatchers.Main) {
                try { onDone() } catch (t: Throwable) { CrashLog.error("zero trust: $team after activation", t) }
            }
        }
    }

    /** What the core answered, turned into the state, the log and the saved team. True when the team is on. */
    private fun finish(ctx: Context, team: String, keep: Invite?, onlyMasque: Boolean, had: Boolean, r: Kanki.TeamReply): Boolean {
        val wgOk = if (onlyMasque) team(ctx) == team else r.wg?.ok == true && WarpWg.load(identityFile(ctx, team)) != null
        val mqOk = r.masque?.ok == true
        r.wg?.takeIf { !it.ok && !it.skipped }?.let { Engine.note("zero trust: $team WireGuard device: ERR ${it.code}: ${it.detail}") }
        r.masque?.takeIf { !it.ok && !it.skipped }?.let { Engine.note("zero trust: $team MASQUE device: ERR ${it.code}: ${it.detail}") }
        if (!wgOk) {
            val code = r.code.ifBlank { r.wg?.code.orEmpty() }.ifBlank { Err.CORE_ERROR }
            val why = r.detail.ifBlank { r.wg?.detail.orEmpty() }.ifBlank {
                if (r.wg?.ok == true) "the core said WireGuard was made, but ${wgName(team)} is not a WireGuard account" else "no answer from the core"
            }
            Engine.note("zero trust: $team failed: ERR $code: $why")
            _state.value = if (onlyMasque) State(Step.ON, team, had, error = code) else State(team = team, error = code)
            return false
        }
        val p = sp(ctx).edit().putString("zt_team", team)
        val sealed = keep?.let { SecretBox.seal(it.secret) }
        if (keep != null && sealed != null) p.putString("zt_sid", keep.clientId).putString("zt_secret", sealed)
        else if (keep != null) p.remove("zt_sid").remove("zt_secret")
        else if (!onlyMasque) p.remove("zt_sid").remove("zt_secret")
        p.apply()
        val masque = mqOk || masqueFile(ctx) != null
        Engine.note("zero trust: team $team: WireGuard ${if (onlyMasque) "kept" else "registered (${r.wg?.v4}, gateway ${r.wg?.endpoint})"}; " +
            "MASQUE ${if (mqOk) "registered (${r.masque?.v4}, gateway ${r.masque?.endpoint})" else "not made"}")
        _state.value = State(Step.ON, team = team, masque = masque,
            error = if (!masque) (r.masque?.code?.ifBlank { null } ?: Err.Z_MASQUE_NO_CERT) else "")
        runCatching { IpTest.load(ctx) }.onFailure { CrashLog.error("zero trust: loading the lists", it) }
        return true
    }

    /** Leaves the team on this phone: its files, the saved name and code go; WARP stays as it was. */
    fun remove(ctx: Context) {
        job?.cancel()
        val team = sp(ctx).getString("zt_team", null)
        if (team != null) {
            listOf(wgName(team), masqueName(team), "team-masque-$team.json").forEach { File(Kanki.dir(ctx), it).delete() }
            File(File(ctx.filesDir, "warp"), "identity-team-$team.toml").delete()
        }
        sp(ctx).edit().remove("zt_team").remove("zt_sid").remove("zt_secret").apply()
        Engine.note("zero trust: removed${team?.let { " ($it)" } ?: ""}")
        _state.value = State()
    }

    /** Clears a shown error (the popup was closed). */
    fun clearError() {
        if (_state.value.error.isNotEmpty() && _state.value.step != Step.WORKING) _state.value = _state.value.copy(error = "")
    }
}
