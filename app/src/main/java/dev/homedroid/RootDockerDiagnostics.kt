package dev.homedroid

import android.content.Context
import org.json.JSONObject

/** Read-only, opt-in snapshot of kernel and Android runtime prerequisites for Docker. */
object RootDockerDiagnostics : RootFeature {
    override val id = "docker-diagnostics"
    @Volatile private var report: RootDockerCore.Report? = null
    @Volatile private var scannedAt = 0L

    private fun scan(shell: RootShell): RootCore.Outcome {
        val result = shell.run(RootDockerCore.scanScript(), RootCore.COMMAND_TIMEOUT_MS)
        if (result.code != 0) return result.outcome
        report = RootDockerCore.parse(result.output)
        scannedAt = System.currentTimeMillis()
        return RootCore.Outcome.OK
    }

    override fun apply(ctx: Context, shell: RootShell, settings: JSONObject): RootCore.Outcome = scan(shell)

    override fun revert(ctx: Context, shell: RootShell, settings: JSONObject): RootCore.Outcome = RootCore.Outcome.OK

    override fun status(ctx: Context, settings: JSONObject): JSONObject {
        val current = report ?: return RootDockerCore.emptyJson()
        return current.json().put("scanned", true).put("scannedAt", scannedAt / 1000)
    }

    override fun action(ctx: Context, shell: RootShell, settings: JSONObject, action: String, body: JSONObject): RootCore.Outcome? =
        if (action == "scan") scan(shell) else null
}
