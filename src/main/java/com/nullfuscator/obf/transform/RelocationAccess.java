package com.nullfuscator.obf.transform;

import com.nullfuscator.obf.core.ObfContext;
import org.objectweb.asm.ConstantDynamic;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.*;

import java.util.HashSet;
import java.util.Set;

final class RelocationAccess {
    private final ObfContext ctx;

    RelocationAccess(ObfContext ctx) {
        this.ctx = ctx;
    }

    boolean canMove(ClassNode owner, MethodNode method) {
        if ((method.access & Opcodes.ACC_SYNCHRONIZED) != 0
                || !typeAccessible(Type.getMethodType(method.desc))) return false;
        if ((method.access & Opcodes.ACC_STATIC) == 0 && !classAccessible(owner.name)) return false;
        for (TryCatchBlockNode block : method.tryCatchBlocks) {
            if (block.type != null && !classAccessible(block.type)) return false;
        }
        for (AbstractInsnNode insn : method.instructions) {
            if (insn instanceof MethodInsnNode call) {
                if (call.getOpcode() == Opcodes.INVOKESPECIAL && !call.name.equals("<init>")) return false;
                if (!memberAccessible(call.owner, call.name, call.desc, true)) return false;
            } else if (insn instanceof FieldInsnNode field) {
                if (!memberAccessible(field.owner, field.name, field.desc, false)) return false;
                if (field.getOpcode() == Opcodes.PUTFIELD || field.getOpcode() == Opcodes.PUTSTATIC) {
                    Integer flags = memberAccess(field.owner, field.name, field.desc, false, new HashSet<>());
                    if (flags == null || (flags & Opcodes.ACC_FINAL) != 0) return false;
                }
            } else if (insn instanceof TypeInsnNode type) {
                if (!classAccessible(type.desc)) return false;
            } else if (insn instanceof MultiANewArrayInsnNode array) {
                if (!typeAccessible(Type.getType(array.desc))) return false;
            } else if (insn instanceof LdcInsnNode ldc) {
                if (!constantAccessible(ldc.cst)) return false;
            } else if (insn instanceof InvokeDynamicInsnNode) {
                return false;
            }
        }
        return true;
    }

    private boolean constantAccessible(Object value) {
        if (value instanceof Type type) return typeAccessible(type);
        if (value instanceof Handle handle) {
            if (handle.getTag() == Opcodes.H_INVOKESPECIAL) return false;
            return memberAccessible(handle.getOwner(), handle.getName(), handle.getDesc(),
                    handle.getTag() > Opcodes.H_PUTSTATIC);
        }
        if (value instanceof ConstantDynamic) return false;
        return true;
    }

    private boolean memberAccessible(String owner, String name, String desc, boolean method) {
        if (!classAccessible(owner) || !typeAccessible(Type.getType(desc))) return false;
        Integer flags = memberAccess(owner, name, desc, method, new HashSet<>());
        return flags != null && (flags & Opcodes.ACC_PUBLIC) != 0;
    }

    private Integer memberAccess(String owner, String name, String desc, boolean method, Set<String> seen) {
        if (!seen.add(owner)) return null;
        ClassNode node = node(owner);
        if (node == null) return null;
        if (method) {
            for (MethodNode candidate : node.methods) {
                if (candidate.name.equals(name) && candidate.desc.equals(desc)) return candidate.access;
            }
        } else {
            for (FieldNode candidate : node.fields) {
                if (candidate.name.equals(name) && candidate.desc.equals(desc)) return candidate.access;
            }
        }
        if (name.equals("<init>")) return null;
        if (!method) {
            for (String itf : node.interfaces) {
                Integer flags = memberAccess(itf, name, desc, false, seen);
                if (flags != null) return flags;
            }
        }
        if (node.superName != null) {
            Integer flags = memberAccess(node.superName, name, desc, method, seen);
            if (flags != null) return flags;
        }
        if (method) {
            for (String itf : node.interfaces) {
                Integer flags = memberAccess(itf, name, desc, true, seen);
                if (flags != null) return flags;
            }
        }
        return null;
    }

    private boolean typeAccessible(Type type) {
        return switch (type.getSort()) {
            case Type.OBJECT -> classAccessible(type.getInternalName());
            case Type.ARRAY -> typeAccessible(type.getElementType());
            case Type.METHOD -> {
                boolean accessible = typeAccessible(type.getReturnType());
                for (Type argument : type.getArgumentTypes()) accessible &= typeAccessible(argument);
                yield accessible;
            }
            default -> true;
        };
    }

    private boolean classAccessible(String name) {
        if (name.startsWith("[")) return typeAccessible(Type.getType(name));
        ClassNode node = node(name);
        return node != null && (node.access & Opcodes.ACC_PUBLIC) != 0;
    }

    private ClassNode node(String name) {
        ClassNode owned = ctx.getClass(name);
        if (owned != null) return owned;
        return ctx.classPath().header(name);
    }
}
