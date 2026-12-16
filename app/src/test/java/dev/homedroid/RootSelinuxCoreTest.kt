package dev.homedroid

import org.junit.Assert.*
import org.junit.Test

class RootSelinuxCoreTest {
    @Test fun parsesKernelModes() {
        assertEquals(RootSelinuxCore.Mode.ENFORCING, RootSelinuxCore.parse("Enforcing"))
        assertEquals(RootSelinuxCore.Mode.PERMISSIVE, RootSelinuxCore.parse("Permissive"))
        assertEquals(RootSelinuxCore.Mode.DISABLED, RootSelinuxCore.parse("Disabled"))
        assertEquals(RootSelinuxCore.Mode.UNKNOWN, RootSelinuxCore.parse(null))
    }

    @Test fun onlyRuntimeModesMapToSetenforce() {
        assertEquals("1", RootSelinuxCore.runtimeValue(RootSelinuxCore.Mode.ENFORCING))
        assertEquals("0", RootSelinuxCore.runtimeValue(RootSelinuxCore.Mode.PERMISSIVE))
        assertNull(RootSelinuxCore.runtimeValue(RootSelinuxCore.Mode.DISABLED))
        assertNull(RootSelinuxCore.runtimeValue(RootSelinuxCore.Mode.UNKNOWN))
    }
}
