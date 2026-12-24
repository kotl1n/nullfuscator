package com.nullfuscator.obf.util;

import com.nullfuscator.obf.core.ObfContext;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.analysis.SimpleVerifier;

import java.util.ArrayDeque;
import java.util.HashSet;
import java.util.Set;

/**
 * Verifier over the input and its class path. Unlike SimpleVerifier it never loads classes, and it
 * fails on a missing type instead of guessing, so a derived type can be used for a checked cast.
 */
public final class TypeVerifier extends SimpleVerifier {

    private static final Set<String> ARRAY_SUPERTYPES = Set.of(
            "java/lang/Object", "java/lang/Cloneable", "java/io/Serializable");

    private final ObfContext ctx;

    public TypeVerifier(ObfContext ctx) {
        super(Opcodes.ASM9, null, null, null, false);
        this.ctx = ctx;
    }

    private ClassNode header(String name) {
        ClassNode owned = ctx.getClass(name);
        ClassNode node = owned != null ? owned : ctx.classPath().header(name);
        if (node == null) {
            throw new IllegalStateException("missing type " + name);
        }
        return node;
    }

    /** True when code in {@code from} may name the type in a cast. */
    public boolean accessible(ClassNode from, Type type) {
        Type element = type.getSort() == Type.ARRAY ? type.getElementType() : type;
        if (element.getSort() != Type.OBJECT) {
            return true;
        }
        String name = element.getInternalName();
        return (header(name).access & Opcodes.ACC_PUBLIC) != 0 || packageOf(name).equals(packageOf(from.name));
    }

    private static String packageOf(String name) {
        return name.substring(0, name.lastIndexOf('/') + 1);
    }

    // SimpleVerifier only uses this to confirm that a value is an object.
    @Override
    protected Class<?> getClass(Type type) {
        return Object.class;
    }

    @Override
    public boolean isInterface(Type type) {
        return type.getSort() == Type.OBJECT
                && (header(type.getInternalName()).access & Opcodes.ACC_INTERFACE) != 0;
    }

    @Override
    protected Type getSuperClass(Type type) {
        if (type.getSort() == Type.ARRAY) {
            return Type.getObjectType("java/lang/Object");
        }
        String parent = header(type.getInternalName()).superName;
        return parent == null ? null : Type.getObjectType(parent);
    }

    @Override
    protected boolean isAssignableFrom(Type target, Type source) {
        if (target.equals(source)) {
            return true;
        }
        if (source.getSort() == Type.ARRAY) {
            if (target.getSort() != Type.ARRAY) {
                return target.getSort() == Type.OBJECT && ARRAY_SUPERTYPES.contains(target.getInternalName());
            }
            // Peeling one dimension reduces int[][] to int[], which is itself an object.
            return isAssignableFrom(component(target), component(source));
        }
        if (target.getSort() != Type.OBJECT || source.getSort() != Type.OBJECT) {
            return false;
        }
        String wanted = target.getInternalName();
        if (wanted.equals("java/lang/Object")) {
            return true;
        }
        Set<String> seen = new HashSet<>();
        ArrayDeque<String> queue = new ArrayDeque<>();
        queue.add(source.getInternalName());
        while (!queue.isEmpty()) {
            String name = queue.poll();
            if (!seen.add(name)) {
                continue;
            }
            if (name.equals(wanted)) {
                return true;
            }
            ClassNode node = header(name);
            if (node.superName != null) {
                queue.add(node.superName);
            }
            queue.addAll(node.interfaces);
        }
        return false;
    }

    private static Type component(Type array) {
        return Type.getType(array.getDescriptor().substring(1));
    }
}
