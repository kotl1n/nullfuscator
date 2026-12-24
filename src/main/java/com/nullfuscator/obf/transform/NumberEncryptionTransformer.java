package com.nullfuscator.obf.transform;

import com.nullfuscator.obf.core.ObfContext;
import com.nullfuscator.obf.core.Transformer;
import com.nullfuscator.obf.util.OpaqueInts;
import org.objectweb.asm.tree.*;
import org.objectweb.asm.tree.analysis.Analyzer;
import org.objectweb.asm.tree.analysis.AnalyzerException;
import org.objectweb.asm.tree.analysis.BasicInterpreter;
import org.objectweb.asm.tree.analysis.BasicValue;
import org.objectweb.asm.tree.analysis.Frame;

import static org.objectweb.asm.Opcodes.*;

public final class NumberEncryptionTransformer implements Transformer {

    @Override
    public String id() {
        return "numberEncryption";
    }

    @Override
    public String description() {
        return "hide numeric constants behind polymorphic runtime math";
    }

    @Override
    public void transform(ObfContext ctx) {
        int touchedClasses = 0;
        int rewritten = 0;
        boolean trackEncodedNumbers = ctx.config().section("antiAI").enabled();
        int layers = Math.max(2, Math.min(5, ctx.config().section(id()).getInt("layers", 3)));
        int opaquePercent = Math.max(0, Math.min(100, ctx.config().section(id()).getInt("opaquePercent", 0)));
        int opaque = 0;

        for (ClassNode cn : ctx.targets(id())) {
            boolean touched = false;
            if (com.nullfuscator.obf.core.Limits.hugeClass(cn)) {
                continue;
            }

            for (MethodNode mn : cn.methods) {
                if (ctx.isExcluded(id(), cn, mn) || ctx.isAiHelper(mn)) {
                    continue;
                }
                if ((mn.access & (ACC_ABSTRACT | ACC_NATIVE)) != 0) {
                    continue;
                }
                if (mn.instructions == null || mn.instructions.size() == 0) {
                    continue;
                }
                if (com.nullfuscator.obf.core.Limits.oversizeMethod(mn)) {
                    continue;
                }
                if (mn.name.equals("<init>") || mn.name.equals("<clinit>")) {
                    continue;
                }

                Frame<BasicValue>[] frames = opaquePercent == 0 ? null : frames(cn, mn);
                AbstractInsnNode[] code = mn.instructions.toArray();
                for (int position = 0; position < code.length; position++) {
                    AbstractInsnNode insn = code[position];
                    boolean scaffold = ctx.isScaffold(insn);
                    int depth = scaffold ? 2 : layers;
                    int local = frames != null && insn.getOpcode() >= 0 && !scaffold
                            && ctx.random().nextInt(100) < opaquePercent
                            ? OpaqueInts.live(frames[position], ctx.random()) : -1;
                    InsnList repl = null;

                    if (insn instanceof IntInsnNode ii) {
                        int op = ii.getOpcode();
                        if (op == BIPUSH || op == SIPUSH) {
                            repl = encodeInt(ctx, ii.operand, depth, local);
                        }
                    } else if (insn instanceof LdcInsnNode ldc) {
                        Object cst = ldc.cst;
                        if (cst instanceof Integer i) {
                            repl = encodeInt(ctx, i, depth, local);
                        } else if (cst instanceof Long l) {
                            repl = encodeLong(ctx, l, depth, local);
                        } else if (cst instanceof Float f) {
                            repl = encodeFloat(ctx, f, depth, local);
                        } else if (cst instanceof Double d) {
                            repl = encodeDouble(ctx, d, depth, local);
                        }
                    } else {
                        int op = insn.getOpcode();
                        if (op >= ICONST_M1 && op <= ICONST_5) {
                            repl = encodeInt(ctx, op - ICONST_0, depth, local);
                        } else if (op == LCONST_0) {
                            repl = encodeLong(ctx, 0L, depth, local);
                        } else if (op == LCONST_1) {
                            repl = encodeLong(ctx, 1L, depth, local);
                        } else if (op >= FCONST_0 && op <= FCONST_2) {
                            repl = encodeFloat(ctx, op - FCONST_0, depth, local);
                        } else if (op >= DCONST_0 && op <= DCONST_1) {
                            repl = encodeDouble(ctx, op - DCONST_0, depth, local);
                        }
                    }

                    if (repl != null) {
                        // Check the projected size, not only the input method: one pass
                        // can otherwise expand a near-limit method several times over.
                        if (mn.instructions.size() - 1 + repl.size()
                                > com.nullfuscator.obf.core.Limits.MAX_GROW_INSNS) {
                            break;
                        }

                        if (trackEncodedNumbers) {
                            for (AbstractInsnNode encoded : repl) {
                                if (encoded instanceof LdcInsnNode
                                        || encoded instanceof IntInsnNode
                                        || (encoded.getOpcode() >= ICONST_M1
                                            && encoded.getOpcode() <= DCONST_1)) {
                                    ctx.markEncodedNumber(encoded);
                                }
                            }
                        }

                        if (scaffold) {
                            ctx.markScaffold(repl);
                        }
                        mn.instructions.insertBefore(insn, repl);
                        mn.instructions.remove(insn);
                        rewritten++;
                        opaque += local >= 0 ? 1 : 0;
                        touched = true;
                    }
                }
            }
            if (touched) {
                touchedClasses++;
            }
        }

        ctx.log().debug(id() + ": rewrote " + rewritten + " numeric constants across "
                + touchedClasses + " classes using " + layers + " layers, " + opaque + " bound to live values");
    }

    private static Frame<BasicValue>[] frames(ClassNode cn, MethodNode mn) {
        try {
            return new Analyzer<>(new BasicInterpreter()).analyzeAndComputeMaxs(cn.name, mn);
        } catch (AnalyzerException | RuntimeException e) {
            return null;
        }
    }

    private static InsnList encodeFloat(ObfContext ctx, float value, int layers, int local) {
        // Encode raw bits: floating-point arithmetic would lose signed zero and NaN payloads.
        InsnList il = encodeInt(ctx, Float.floatToRawIntBits(value), layers, local);
        il.add(new MethodInsnNode(INVOKESTATIC, "java/lang/Float", "intBitsToFloat", "(I)F", false));
        return il;
    }

    private static InsnList encodeDouble(ObfContext ctx, double value, int layers, int local) {
        InsnList il = encodeLong(ctx, Double.doubleToRawLongBits(value), layers, local);
        il.add(new MethodInsnNode(INVOKESTATIC, "java/lang/Double", "longBitsToDouble", "(J)D", false));
        return il;
    }

    private static void addZero(ObfContext ctx, InsnList out, int local) {
        InsnList zero = new InsnList();
        OpaqueInts.zero(zero, local, ctx.random());
        ctx.markScaffold(zero);
        out.add(zero);
    }

    private static InsnList encodeInt(ObfContext ctx, int v, int layers, int local) {
        int[] op = new int[layers];
        int[] key = new int[layers];
        int encoded = v;

        for (int i = 0; i < layers; i++) {
            op[i] = ctx.random().nextInt(4);
            key[i] = ctx.random().nextInt();
            encoded = switch (op[i]) {
                case 0 -> encoded ^ key[i];
                case 1 -> encoded - key[i];
                case 2 -> encoded + key[i];
                default -> -encoded;
            };
        }

        InsnList il = new InsnList();
        il.add(pushInt(encoded));
        if (local >= 0) {
            // Zero for every value of the local, but not a constant to a folding tool.
            addZero(ctx, il, local);
            il.add(new InsnNode(ctx.random().nextBoolean() ? IXOR : IADD));
        }
        for (int i = layers - 1; i >= 0; i--) {
            switch (op[i]) {
                case 0 -> {
                    il.add(pushInt(key[i]));
                    il.add(new InsnNode(IXOR));
                }
                case 1 -> {
                    il.add(pushInt(key[i]));
                    il.add(new InsnNode(IADD));
                }
                case 2 -> {
                    il.add(pushInt(key[i]));
                    il.add(new InsnNode(ISUB));
                }
                default -> il.add(new InsnNode(INEG));
            }
        }
        return il;
    }

    private static InsnList encodeLong(ObfContext ctx, long v, int layers, int local) {
        int[] op = new int[layers];
        long[] key = new long[layers];
        long encoded = v;

        for (int i = 0; i < layers; i++) {
            op[i] = ctx.random().nextInt(4);
            key[i] = ctx.random().nextLong();
            encoded = switch (op[i]) {
                case 0 -> encoded ^ key[i];
                case 1 -> encoded - key[i];
                case 2 -> encoded + key[i];
                default -> -encoded;
            };
        }

        InsnList il = new InsnList();
        il.add(pushLong(encoded));
        if (local >= 0) {
            addZero(ctx, il, local);
            il.add(new InsnNode(I2L));
            il.add(new InsnNode(ctx.random().nextBoolean() ? LXOR : LADD));
        }
        for (int i = layers - 1; i >= 0; i--) {
            switch (op[i]) {
                case 0 -> {
                    il.add(pushLong(key[i]));
                    il.add(new InsnNode(LXOR));
                }
                case 1 -> {
                    il.add(pushLong(key[i]));
                    il.add(new InsnNode(LADD));
                }
                case 2 -> {
                    il.add(pushLong(key[i]));
                    il.add(new InsnNode(LSUB));
                }
                default -> il.add(new InsnNode(LNEG));
            }
        }
        return il;
    }

    private static AbstractInsnNode pushInt(int v) {
        if (v >= -1 && v <= 5) {
            return new InsnNode(ICONST_0 + v);
        }
        if (v >= Byte.MIN_VALUE && v <= Byte.MAX_VALUE) {
            return new IntInsnNode(BIPUSH, v);
        }
        if (v >= Short.MIN_VALUE && v <= Short.MAX_VALUE) {
            return new IntInsnNode(SIPUSH, v);
        }
        return new LdcInsnNode(Integer.valueOf(v));
    }

    private static AbstractInsnNode pushLong(long v) {
        if (v == 0L) {
            return new InsnNode(LCONST_0);
        }
        if (v == 1L) {
            return new InsnNode(LCONST_1);
        }
        return new LdcInsnNode(Long.valueOf(v));
    }
}