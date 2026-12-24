package com.nullfuscator.obf.util;

import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.VarInsnNode;
import org.objectweb.asm.tree.analysis.BasicValue;
import org.objectweb.asm.tree.analysis.Frame;

import java.util.ArrayList;
import java.util.List;
import java.util.Random;

/**
 * Expressions over a live local that are zero for every int. Constant folding cannot remove them,
 * because the operand is only known at run time.
 */
public final class OpaqueInts {

    private static final int VARIANTS = 5;

    private OpaqueInts() {
    }

    /** A local that certainly holds an int at this frame, or -1. */
    public static int live(Frame<BasicValue> frame, Random rnd) {
        if (frame == null) {
            return -1;
        }
        List<Integer> candidates = new ArrayList<>();
        for (int i = 0; i < frame.getLocals(); i++) {
            if (frame.getLocal(i) == BasicValue.INT_VALUE) {
                candidates.add(i);
            }
        }
        return candidates.isEmpty() ? -1 : candidates.get(rnd.nextInt(candidates.size()));
    }

    /** Pushes an int that is always zero. */
    public static void zero(InsnList out, int local, Random rnd) {
        int key = rnd.nextInt();
        switch (rnd.nextInt(VARIANTS)) {
            case 0 -> { // (x & k) + (x | k) - (x + k)
                binary(out, local, key, Opcodes.IAND);
                binary(out, local, key, Opcodes.IOR);
                out.add(new InsnNode(Opcodes.IADD));
                binary(out, local, key, Opcodes.IADD);
                out.add(new InsnNode(Opcodes.ISUB));
            }
            case 1 -> { // (x ^ k) + 2 * (x & k) - (x + k)
                binary(out, local, key, Opcodes.IXOR);
                binary(out, local, key, Opcodes.IAND);
                out.add(new InsnNode(Opcodes.ICONST_1));
                out.add(new InsnNode(Opcodes.ISHL));
                out.add(new InsnNode(Opcodes.IADD));
                binary(out, local, key, Opcodes.IADD);
                out.add(new InsnNode(Opcodes.ISUB));
            }
            case 2 -> { // (x | k) - (x & ~k) - k
                binary(out, local, key, Opcodes.IOR);
                binary(out, local, ~key, Opcodes.IAND);
                out.add(new InsnNode(Opcodes.ISUB));
                out.add(push(key));
                out.add(new InsnNode(Opcodes.ISUB));
            }
            case 3 -> { // (x + k) is odd or even, and so is one of its neighbours
                binary(out, local, key, Opcodes.IADD);
                out.add(new InsnNode(Opcodes.DUP));
                out.add(new InsnNode(Opcodes.ICONST_1));
                out.add(new InsnNode(Opcodes.IADD));
                out.add(new InsnNode(Opcodes.IMUL));
                out.add(new InsnNode(Opcodes.ICONST_1));
                out.add(new InsnNode(Opcodes.IAND));
            }
            default -> { // squares are 0 or 1 modulo 4
                binary(out, local, key, Opcodes.IXOR);
                out.add(new InsnNode(Opcodes.DUP));
                out.add(new InsnNode(Opcodes.IMUL));
                out.add(new InsnNode(Opcodes.ICONST_2));
                out.add(new InsnNode(Opcodes.IAND));
            }
        }
    }

    private static void binary(InsnList out, int local, int key, int opcode) {
        out.add(new VarInsnNode(Opcodes.ILOAD, local));
        out.add(push(key));
        out.add(new InsnNode(opcode));
    }

    public static AbstractInsnNode push(int value) {
        if (value >= -1 && value <= 5) {
            return new InsnNode(Opcodes.ICONST_0 + value);
        }
        if (value >= Byte.MIN_VALUE && value <= Byte.MAX_VALUE) {
            return new IntInsnNode(Opcodes.BIPUSH, value);
        }
        if (value >= Short.MIN_VALUE && value <= Short.MAX_VALUE) {
            return new IntInsnNode(Opcodes.SIPUSH, value);
        }
        return new LdcInsnNode(value);
    }
}
