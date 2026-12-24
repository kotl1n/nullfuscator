package com.nullfuscator.obf.util;

import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.VarInsnNode;
import org.objectweb.asm.tree.analysis.SourceInterpreter;
import org.objectweb.asm.tree.analysis.SourceValue;

import java.util.HashMap;
import java.util.Map;

/** Source analysis that also identifies parameters; ASM reports them as values without a producer. */
public final class OriginInterpreter extends SourceInterpreter {

    private final Map<Integer, AbstractInsnNode> parameters = new HashMap<>();

    public OriginInterpreter() {
        super(Opcodes.ASM9);
    }

    @Override
    public SourceValue newParameterValue(boolean instance, int local, Type type) {
        return new SourceValue(type.getSize(), parameters.computeIfAbsent(local,
                slot -> new VarInsnNode(Opcodes.NOP, slot)));
    }

    /** Local slot of the parameter a source stands for, or -1 for a real instruction. */
    public static int parameterSlot(AbstractInsnNode source) {
        return source.getOpcode() == Opcodes.NOP && source instanceof VarInsnNode marker ? marker.var : -1;
    }
}
