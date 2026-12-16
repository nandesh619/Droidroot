package dev.homedroid

/** SELinux mode parsing and the distinction between runtime and boot-time controls. */
object RootSelinuxCore {
    enum class Mode(val id: String) { ENFORCING("enforcing"), PERMISSIVE("permissive"), DISABLED("disabled"), UNKNOWN("unknown") }

    fun parse(raw: String?): Mode = when (raw?.trim()?.lowercase()) {
        "enforcing", "1" -> Mode.ENFORCING
        "permissive", "0" -> Mode.PERMISSIVE
        "disabled" -> Mode.DISABLED
        else -> Mode.UNKNOWN
    }

    /** setenforce can switch only between Enforcing and Permissive, never Disabled. */
    fun runtimeValue(mode: Mode): String? = when (mode) {
        Mode.ENFORCING -> "1"
        Mode.PERMISSIVE -> "0"
        Mode.DISABLED, Mode.UNKNOWN -> null
    }
}
