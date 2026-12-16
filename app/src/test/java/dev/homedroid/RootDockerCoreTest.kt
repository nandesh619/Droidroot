package dev.homedroid

import org.junit.Assert.*
import org.junit.Test

class RootDockerCoreTest {
    @Test fun parsesConfigAndRuntimeSeparately() {
        val output = """
            ===CONFIG===
            CONFIG_NAMESPACES=y
            CONFIG_CGROUPS=y
            CONFIG_OVERLAY_FS=y
            CONFIG_NET_NS=y
            CONFIG_PID_NS=y
            CONFIG_UTS_NS=y
            CONFIG_IPC_NS=y
            CONFIG_BRIDGE=y
            CONFIG_VETH=y
            ===FILESYSTEMS===
            nodev\toverlay
            ===CGROUP_MOUNTS===
            1 2 0:1 / /sys/fs/cgroup rw - cgroup cgroup rw
            ===CGROUPS===
            #subsys_name hierarchy num_cgroups enabled
            cpu 1 1 1
            cpuacct 1 1 1
            memory 1 1 1
            pids 1 1 1
            devices 1 1 1
            ===NAMESPACES===
            mnt=1
            pid=1
            net=1
            uts=1
            ipc=1
            ===TOOLS===
            iptables
            ip6tables
            ip
            bridge
            ===SELINUX===
            Enforcing
        """.trimIndent()
        val r = RootDockerCore.parse(output)
        assertTrue(r.kernelConfigReady)
        assertTrue(r.runtimeReady)
        assertTrue(r.overlayFs)
        assertTrue(r.cgroupV1)
        assertEquals("Enforcing", r.selinux)
    }

    @Test fun missingConfigIsUnknownNotAssumedEnabled() {
        val r = RootDockerCore.parse("===FILESYSTEMS===\nnodev\tsysfs\n===TOOLS===\n")
        assertFalse(r.configAvailable)
        assertFalse(r.kernelConfigReady)
        assertEquals(RootDockerCore.requiredFlags, r.missingRequired)
    }

    @Test fun absentRuntimePrerequisitesAreReported() {
        val r = RootDockerCore.parse("===CONFIG===\nCONFIG_NAMESPACES=y\nCONFIG_CGROUPS=y\nCONFIG_OVERLAY_FS=y\n===FILESYSTEMS===\n===CGROUP_MOUNTS===\n===CGROUPS===\n===NAMESPACES===\nmnt=0\npid=0\nnet=0\nuts=0\nipc=0\n===TOOLS===\n===SELINUX===\nPermissive")
        assertTrue(r.kernelConfigReady)
        assertFalse(r.runtimeReady)
        assertFalse(r.overlayFs)
        assertFalse(r.cgroupV1)
        assertFalse(r.iptables)
    }
}
