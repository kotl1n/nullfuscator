package com.nullfuscator.obf.transform;

import com.nullfuscator.obf.core.Limits;
import com.nullfuscator.obf.util.OpaqueInts;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.analysis.Analyzer;
import org.objectweb.asm.tree.analysis.AnalyzerException;
import org.objectweb.asm.tree.analysis.BasicInterpreter;
import org.objectweb.asm.tree.analysis.BasicValue;
import org.objectweb.asm.tree.analysis.Frame;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Random;

/** Places and building blocks shared by the passes that insert opaque branches. */
final class GuardPoints {

    private static final String[] FAILURES = {
        "java/lang/IllegalStateException", "java/lang/RuntimeException",
        "java/lang/IllegalArgumentException", "java/lang/UnsupportedOperationException"
    };

    /** An instruction reached with an empty stack; {@code local} holds an int there, or is -1. */
    record Point(AbstractInsnNode insn, int local) {
    }

    private GuardPoints() {
    }

    /** Up to {@code limit} random insertion points, or none when the method must stay as it is. */
    static List<Point> pick(ClassNode cn, MethodNode mn, int limit, Random rnd) {
        if (!eligible(mn)) {
            return List.of();
        }
        List<Integer> positions = new ArrayList<>();
        Frame<BasicValue>[] frames;
        AbstractInsnNode[] code = mn.instructions.toArray();
        try {
            frames = new Analyzer<>(new BasicInterpreter()).analyzeAndComputeMaxs(cn.name, mn);
        } catch (AnalyzerException | RuntimeException e) {
            return List.of();
        }
        for (int i = 0; i < code.length; i++) {
            if (code[i].getOpcode() >= 0 && frames[i] != null && frames[i].getStackSize() == 0) {
                positions.add(i);
            }
        }
        Collections.shuffle(positions, rnd);
        List<Point> result = new ArrayList<>();
        for (int position : positions.subList(0, Math.min(limit, positions.size()))) {
            result.add(new Point(code[position], OpaqueInts.live(frames[position], rnd)));
        }
        return result;
    }

    private static boolean eligible(MethodNode mn) {
        if ((mn.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0 || mn.name.startsWith("<")
                || mn.instructions == null || mn.instructions.size() == 0 || Limits.oversizeMethod(mn)) {
            return false;
        }
        for (AbstractInsnNode insn : mn.instructions) {
            // A throwing island between lock and unlock would break structured locking for the JIT.
            if (insn.getOpcode() == Opcodes.MONITORENTER) {
                return false;
            }
        }
        return true;
    }

    /** Jumps to {@code target} on every execution. */
    static void alwaysJump(InsnList out, Point point, LabelNode target, boolean runtimeAllowed, Random rnd) {
        if (point.local >= 0) {
            OpaqueInts.zero(out, point.local, rnd);
            out.add(new JumpInsnNode(Opcodes.IFEQ, target));
            return;
        }
        if (runtimeAllowed) {
            int bit = 1 << rnd.nextInt(32);
            out.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/System",
                    "currentTimeMillis", "()J", false));
            out.add(new InsnNode(Opcodes.L2I));
            out.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Thread",
                    "currentThread", "()Ljava/lang/Thread;", false));
            out.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/System",
                    "identityHashCode", "(Ljava/lang/Object;)I", false));
            out.add(new InsnNode(Opcodes.IXOR));
            out.add(OpaqueInts.push(1 + rnd.nextInt(31)));
            out.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Integer",
                    "rotateLeft", "(II)I", false));
            out.add(OpaqueInts.push(bit));
            out.add(new InsnNode(Opcodes.IOR));
            out.add(OpaqueInts.push(bit));
            out.add(new InsnNode(Opcodes.IAND));
            out.add(new JumpInsnNode(Opcodes.IFNE, target));
            return;
        }
        int value = 1 + rnd.nextInt(10000);
        out.add(OpaqueInts.push(value));
        switch (rnd.nextInt(3)) {
            case 0 -> {
                out.add(new InsnNode(Opcodes.DUP));
                out.add(new InsnNode(Opcodes.IMUL));
                out.add(new JumpInsnNode(Opcodes.IFGT, target));
            }
            case 1 -> {
                out.add(OpaqueInts.push(value));
                out.add(new JumpInsnNode(Opcodes.IF_ICMPEQ, target));
            }
            default -> {
                out.add(new InsnNode(Opcodes.ICONST_1));
                out.add(new InsnNode(Opcodes.IOR));
                out.add(new JumpInsnNode(Opcodes.IFNE, target));
            }
        }
    }

    /** An unreachable exit that looks like ordinary argument or state checking. */
    static void deadEnd(InsnList out, Random rnd) {
        int choice = rnd.nextInt(FAILURES.length + 1);
        if (choice == FAILURES.length) {
            out.add(new InsnNode(Opcodes.ACONST_NULL));
        } else {
            out.add(new TypeInsnNode(Opcodes.NEW, FAILURES[choice]));
            out.add(new InsnNode(Opcodes.DUP));
            out.add(new MethodInsnNode(Opcodes.INVOKESPECIAL, FAILURES[choice], "<init>", "()V", false));
        }
        out.add(new InsnNode(Opcodes.ATHROW));
    }
}
