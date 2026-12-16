package dev.homedroid

import android.content.Context
import org.json.JSONObject

/** SELinux status and safe runtime mode changes. Disabled is reported as boot-time-only. */
object RootSelinux : RootFeature {
    override val id = "selinux"
    @Volatile private var mode = RootSelinuxCore.Mode.UNKNOWN

    private fun scan(shell: RootShell): RootCore.Outcome {
        val result = shell.run("getenforce 2>/dev/null || cat /sys/fs/selinux/enforce 2>/dev/null || true", 5_000)
        if (result.code != 0) return result.outcome
        mode = RootSelinuxCore.parse(result.output)
        return RootCore.Outcome.OK
    }

    override fun apply(ctx: Context, shell: RootShell, settings: JSONObject): RootCore.Outcome = scan(shell)

    override fun revert(ctx: Context, shell: RootShell, settings: JSONObject): RootCore.Outcome = RootCore.Outcome.OK

    override fun status(ctx: Context, settings: JSONObject): JSONObject =
        JSONObject().put("mode", mode.id).put("runtimeChangeSupported", mode == RootSelinuxCore.Mode.ENFORCING || mode == RootSelinuxCore.Mode.PERMISSIVE)

    override fun action(ctx: Context, shell: RootShell, settings: JSONObject, action: String, body: JSONObject): RootCore.Outcome? {
        if (action != "mode") return null
        val requested = when (body.optString("mode").lowercase()) {
            "enforcing" -> RootSelinuxCore.Mode.ENFORCING
            "permissive" -> RootSelinuxCore.Mode.PERMISSIVE
            "disabled" -> RootSelinuxCore.Mode.DISABLED
            else -> return RootCore.Outcome.failed("Choose Enforcing, Permissive or Disabled")
        }
        val value = RootSelinuxCore.runtimeValue(requested)
            ?: return RootCore.Outcome.unsupported("SELinux Disabled requires a boot-time kernel setting (selinux=0) and reboot. This app will not pretend setenforce 0 disables SELinux.")
        val result = shell.run("setenforce $value && getenforce", 5_000)
        if (result.code != 0) return result.outcome
        mode = RootSelinuxCore.parse(result.output)
        return if (mode == requested) RootCore.Outcome.OK
        else RootCore.Outcome.failed("The kernel did not enter ${requested.id} mode")
    }
}
