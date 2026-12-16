package dev.homedroid

import org.json.JSONArray
import org.json.JSONObject

/** Read-only Docker feasibility checks. A positive kernel config alone never means Docker will run. */
object RootDockerCore {
    data class Report(
        val configAvailable: Boolean,
        val flags: Map<String, Boolean>,
        val missingRequired: List<String>,
        val overlayFs: Boolean,
        val cgroupV1: Boolean,
        val cgroupV2: Boolean,
        val cgroupControllers: List<String>,
        val namespaces: Map<String, Boolean>,
        val bridge: Boolean,
        val veth: Boolean,
        val iptables: Boolean,
        val ip6tables: Boolean,
        val selinux: String,
        val notes: List<String>,
    ) {
        val kernelConfigReady get() = configAvailable && missingRequired.isEmpty()
        val runtimeReady get() = kernelConfigReady && overlayFs && cgroupV1 && listOf("cpu", "memory", "pids").all { it in cgroupControllers } && namespaces.values.all { it } && bridge && veth && iptables
        fun json(): JSONObject = JSONObject()
            .put("configAvailable", configAvailable)
            .put("flags", JSONObject().apply { flags.forEach { (k, v) -> put(k, v) } })
            .put("missingRequired", JSONArray(missingRequired))
            .put("overlayFs", overlayFs)
            .put("cgroupV1", cgroupV1)
            .put("cgroupV2", cgroupV2)
            .put("cgroupControllers", JSONArray(cgroupControllers))
            .put("namespaces", JSONObject().apply { namespaces.forEach { (k, v) -> put(k, v) } })
            .put("bridge", bridge).put("veth", veth)
            .put("iptables", iptables).put("ip6tables", ip6tables)
            .put("selinux", selinux)
            .put("kernelConfigReady", kernelConfigReady)
            .put("runtimeReady", runtimeReady)
            .put("notes", JSONArray(notes))
    }

    val requiredFlags = listOf("CONFIG_NAMESPACES", "CONFIG_CGROUPS", "CONFIG_OVERLAY_FS")
    val optionalFlags = listOf("CONFIG_UTS_NS", "CONFIG_NET_NS", "CONFIG_PID_NS", "CONFIG_IPC_NS", "CONFIG_USER_NS", "CONFIG_BRIDGE", "CONFIG_VETH")

    /** Output format is section markers followed by plain text; missing sections are treated as unavailable. */
    fun parse(output: String): Report {
        fun section(name: String): String? {
            val marker = "===${name}===\n"
            val start = output.indexOf(marker)
            if (start < 0) return null
            val from = start + marker.length
            val next = output.indexOf("\n===", from)
            return (if (next < 0) output.substring(from) else output.substring(from, next)).trim()
        }
        val config = section("CONFIG")?.takeIf { it.isNotBlank() }
        val configValues = config.orEmpty().lineSequence().map { it.trim().substringBefore('=') to it.trim().substringAfter('=', "") }.toMap()
        val enabled = configValues.filterValues { it == "y" || it == "m" }.keys
        val builtIn = configValues.filterValues { it == "y" }.keys
        val allFlags = requiredFlags + optionalFlags
        val flags = allFlags.associateWith { it in enabled }
        val missing = if (config == null) requiredFlags else requiredFlags.filter { it !in enabled }
        val fs = section("FILESYSTEMS").orEmpty()
        val mounts = section("CGROUP_MOUNTS").orEmpty()
        val cgroups = section("CGROUPS").orEmpty().lines().map { it.trim().split(Regex("\\s+")) }.filter { it.size >= 4 && it[0].isNotBlank() && !it[0].startsWith("#") && it[3] == "1" }.map { it[0] }
        val ns = section("NAMESPACES").orEmpty()
        val nsFlags = listOf("mnt", "pid", "net", "uts", "ipc").associateWith { ns.lines().any { line -> line.trim().startsWith("$it=") && line.substringAfter('=').trim() == "1" } }
        val tools = section("TOOLS").orEmpty().lines().map { it.trim() }.toSet()
        val netModules = section("NET_MODULES").orEmpty().lines().map { it.trim() }.toSet()
        val notes = buildList {
            if (config == null) add("Kernel config is not exposed at /proc/config.gz; config flags are unknown.")
            if (!fs.contains("overlay", ignoreCase = true)) add("OverlayFS is not currently listed in /proc/filesystems.")
            if (!mounts.contains("cgroup") && !mounts.contains("cgroup2")) add("No cgroup filesystem is currently mounted.")
            val missingControllers = listOf("cpu", "memory", "pids").filterNot { it in cgroups }
            if (missingControllers.isNotEmpty()) add("Required cgroup controllers are not enabled: ${missingControllers.joinToString(", ")}.")
            if (mounts.contains("cgroup2") && !mounts.contains("cgroup ")) add("Only cgroup v2 appears mounted; this Android setup needs a verified controller layout before Docker can be judged.")
            if (!tools.contains("iptables")) add("iptables was not found in PATH.")
            if (!tools.contains("ip6tables")) add("ip6tables was not found in PATH.")
            if (section("SELINUX").isNullOrBlank()) add("SELinux mode could not be read.")
            add("This is a capability snapshot, not a Docker compatibility guarantee; cgroups, mounts, networking and Android policy need device testing.")
        }
        return Report(
            config != null, flags, missing,
            fs.contains("overlay", ignoreCase = true),
            mounts.contains("cgroup ") && cgroups.isNotEmpty(),
            mounts.contains("cgroup2"),
            cgroups,
            nsFlags,
            "CONFIG_BRIDGE" in builtIn || netModules.contains("bridge=1"),
            "CONFIG_VETH" in builtIn || netModules.contains("veth=1"),
            tools.contains("iptables"), tools.contains("ip6tables"),
            section("SELINUX")?.ifBlank { "Unknown" } ?: "Unknown",
            notes,
        )
    }

    fun scanScript(): String = """
        echo '===CONFIG==='
        zcat /proc/config.gz 2>/dev/null | grep -E '^CONFIG_(NAMESPACES|CGROUPS|OVERLAY_FS|UTS_NS|NET_NS|PID_NS|IPC_NS|USER_NS|BRIDGE|VETH)=' || true
        echo '===FILESYSTEMS==='
        cat /proc/filesystems 2>/dev/null || true
        echo '===CGROUP_MOUNTS==='
        grep -E ' - cgroup2? ' /proc/self/mountinfo 2>/dev/null || true
        echo '===CGROUPS==='
        cat /proc/cgroups 2>/dev/null || true
        echo '===NAMESPACES==='
        for n in mnt pid net uts ipc; do [ -e /proc/self/ns/${'$'}n ] && echo "${'$'}n=1" || echo "${'$'}n=0"; done
        echo '===TOOLS==='
        for b in iptables ip6tables ip modprobe; do command -v "${'$'}b" >/dev/null 2>&1 && echo "${'$'}b"; done
        echo '===NET_MODULES==='
        [ -d /sys/module/bridge ] && echo bridge=1 || echo bridge=0
        [ -d /sys/module/veth ] && echo veth=1 || echo veth=0
        echo '===SELINUX==='
        getenforce 2>/dev/null || cat /sys/fs/selinux/enforce 2>/dev/null || true
    """.trimIndent()

    fun emptyJson(): JSONObject = JSONObject().put("scanned", false).put("message", "Run a scan after granting root access.")
}
}n ] && echo "${'
        echo '===TOOLS==='
        for b in iptables ip6tables ip modprobe; do command -v "$b" >/dev/null 2>&1 && echo "$b"; done
        echo '===NET_MODULES==='
        [ -d /sys/module/bridge ] && echo bridge=1 || echo bridge=0
        [ -d /sys/module/veth ] && echo veth=1 || echo veth=0
        echo '===SELINUX==='
        getenforce 2>/dev/null || cat /sys/fs/selinux/enforce 2>/dev/null || true
    """.trimIndent()

    fun emptyJson(): JSONObject = JSONObject().put("scanned", false).put("message", "Run a scan after granting root access.")
}
}n=1" || echo "${'
        echo '===TOOLS==='
        for b in iptables ip6tables ip modprobe; do command -v "$b" >/dev/null 2>&1 && echo "$b"; done
        echo '===NET_MODULES==='
        [ -d /sys/module/bridge ] && echo bridge=1 || echo bridge=0
        [ -d /sys/module/veth ] && echo veth=1 || echo veth=0
        echo '===SELINUX==='
        getenforce 2>/dev/null || cat /sys/fs/selinux/enforce 2>/dev/null || true
    """.trimIndent()

    fun emptyJson(): JSONObject = JSONObject().put("scanned", false).put("message", "Run a scan after granting root access.")
}
}n=0"; done
        echo '===TOOLS==='
        for b in iptables ip6tables ip modprobe; do command -v "$b" >/dev/null 2>&1 && echo "$b"; done
        echo '===NET_MODULES==='
        [ -d /sys/module/bridge ] && echo bridge=1 || echo bridge=0
        [ -d /sys/module/veth ] && echo veth=1 || echo veth=0
        echo '===SELINUX==='
        getenforce 2>/dev/null || cat /sys/fs/selinux/enforce 2>/dev/null || true
    """.trimIndent()

    fun emptyJson(): JSONObject = JSONObject().put("scanned", false).put("message", "Run a scan after granting root access.")
}
}b" >/dev/null 2>&1 && echo "${'
        echo '===NET_MODULES==='
        [ -d /sys/module/bridge ] && echo bridge=1 || echo bridge=0
        [ -d /sys/module/veth ] && echo veth=1 || echo veth=0
        echo '===SELINUX==='
        getenforce 2>/dev/null || cat /sys/fs/selinux/enforce 2>/dev/null || true
    """.trimIndent()

    fun emptyJson(): JSONObject = JSONObject().put("scanned", false).put("message", "Run a scan after granting root access.")
}
}n ] && echo "${'
        echo '===TOOLS==='
        for b in iptables ip6tables ip modprobe; do command -v "$b" >/dev/null 2>&1 && echo "$b"; done
        echo '===NET_MODULES==='
        [ -d /sys/module/bridge ] && echo bridge=1 || echo bridge=0
        [ -d /sys/module/veth ] && echo veth=1 || echo veth=0
        echo '===SELINUX==='
        getenforce 2>/dev/null || cat /sys/fs/selinux/enforce 2>/dev/null || true
    """.trimIndent()

    fun emptyJson(): JSONObject = JSONObject().put("scanned", false).put("message", "Run a scan after granting root access.")
}
}n=1" || echo "${'
        echo '===TOOLS==='
        for b in iptables ip6tables ip modprobe; do command -v "$b" >/dev/null 2>&1 && echo "$b"; done
        echo '===NET_MODULES==='
        [ -d /sys/module/bridge ] && echo bridge=1 || echo bridge=0
        [ -d /sys/module/veth ] && echo veth=1 || echo veth=0
        echo '===SELINUX==='
        getenforce 2>/dev/null || cat /sys/fs/selinux/enforce 2>/dev/null || true
    """.trimIndent()

    fun emptyJson(): JSONObject = JSONObject().put("scanned", false).put("message", "Run a scan after granting root access.")
}
}n=0"; done
        echo '===TOOLS==='
        for b in iptables ip6tables ip modprobe; do command -v "$b" >/dev/null 2>&1 && echo "$b"; done
        echo '===NET_MODULES==='
        [ -d /sys/module/bridge ] && echo bridge=1 || echo bridge=0
        [ -d /sys/module/veth ] && echo veth=1 || echo veth=0
        echo '===SELINUX==='
        getenforce 2>/dev/null || cat /sys/fs/selinux/enforce 2>/dev/null || true
    """.trimIndent()

    fun emptyJson(): JSONObject = JSONObject().put("scanned", false).put("message", "Run a scan after granting root access.")
}
}b"; done
        echo '===NET_MODULES==='
        [ -d /sys/module/bridge ] && echo bridge=1 || echo bridge=0
        [ -d /sys/module/veth ] && echo veth=1 || echo veth=0
        echo '===SELINUX==='
        getenforce 2>/dev/null || cat /sys/fs/selinux/enforce 2>/dev/null || true
    """.trimIndent()

    fun emptyJson(): JSONObject = JSONObject().put("scanned", false).put("message", "Run a scan after granting root access.")
}
}n ] && echo "${'
        echo '===TOOLS==='
        for b in iptables ip6tables ip modprobe; do command -v "$b" >/dev/null 2>&1 && echo "$b"; done
        echo '===NET_MODULES==='
        [ -d /sys/module/bridge ] && echo bridge=1 || echo bridge=0
        [ -d /sys/module/veth ] && echo veth=1 || echo veth=0
        echo '===SELINUX==='
        getenforce 2>/dev/null || cat /sys/fs/selinux/enforce 2>/dev/null || true
    """.trimIndent()

    fun emptyJson(): JSONObject = JSONObject().put("scanned", false).put("message", "Run a scan after granting root access.")
}
}n=1" || echo "${'
        echo '===TOOLS==='
        for b in iptables ip6tables ip modprobe; do command -v "$b" >/dev/null 2>&1 && echo "$b"; done
        echo '===NET_MODULES==='
        [ -d /sys/module/bridge ] && echo bridge=1 || echo bridge=0
        [ -d /sys/module/veth ] && echo veth=1 || echo veth=0
        echo '===SELINUX==='
        getenforce 2>/dev/null || cat /sys/fs/selinux/enforce 2>/dev/null || true
    """.trimIndent()

    fun emptyJson(): JSONObject = JSONObject().put("scanned", false).put("message", "Run a scan after granting root access.")
}
}n=0"; done
        echo '===TOOLS==='
        for b in iptables ip6tables ip modprobe; do command -v "$b" >/dev/null 2>&1 && echo "$b"; done
        echo '===NET_MODULES==='
        [ -d /sys/module/bridge ] && echo bridge=1 || echo bridge=0
        [ -d /sys/module/veth ] && echo veth=1 || echo veth=0
        echo '===SELINUX==='
        getenforce 2>/dev/null || cat /sys/fs/selinux/enforce 2>/dev/null || true
    """.trimIndent()

    fun emptyJson(): JSONObject = JSONObject().put("scanned", false).put("message", "Run a scan after granting root access.")
}
