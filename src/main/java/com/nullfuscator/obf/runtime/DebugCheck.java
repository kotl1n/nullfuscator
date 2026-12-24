package com.nullfuscator.obf.runtime;

import java.lang.management.ManagementFactory;

public final class DebugCheck {

    private DebugCheck() {
    }

    // The arguments of a running JVM never change, and the JIT drops checks of a constant.
    private static final boolean DETECTED = compute();

    private static boolean rejectAgents() {
        return false;
    }

    public static boolean detected() {
        return DETECTED;
    }

    private static boolean compute() {
        try {
            for (String s : ManagementFactory.getRuntimeMXBean().getInputArguments()) {
                if (s.contains("jdwp") || s.contains("-Xdebug") || s.contains("-Xrunjdwp")) {
                    return true;
                }
                if (rejectAgents() && (s.startsWith("-javaagent:")
                        || s.startsWith("-agentpath:")
                        || s.startsWith("-agentlib:"))) {
                    return true;
                }
            }
        } catch (Throwable ignored) {
            // Runtime MXBean may be unavailable in restricted environments.
        }
        return false;
    }
}