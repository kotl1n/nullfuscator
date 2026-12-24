package com.nullfuscator.obf.transform;

import com.nullfuscator.obf.core.KeepPolicy;
import com.nullfuscator.obf.core.ObfContext;
import com.nullfuscator.obf.core.Transformer;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;

import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.Set;

/**
 * Turns {@code Class.forName("a.B")} into a lookup by {@code B.class.getName()}, which later class
 * renaming follows. It runs before string encryption, while the literal is still recognizable.
 */
public final class ReflectionLiteralTransformer implements Transformer {

    @Override
    public String id() {
        return "reflectionLiterals";
    }

    @Override
    public String description() {
        return "bind reflective class names to renameable class constants";
    }

    @Override
    public boolean isEnabled(ObfContext ctx) {
        return ctx.config().section("classRenamer").enabled() && !ctx.keep().classLiterals().isEmpty();
    }

    @Override
    public void transform(ObfContext ctx) {
        Set<LdcInsnNode> rewritten = Collections.newSetFromMap(new IdentityHashMap<>());
        int kept = 0;
        for (KeepPolicy.ClassLiteral literal : ctx.keep().classLiterals()) {
            ClassNode target = ctx.getClass(literal.target());
            if (rewritten.contains(literal.site())) {
                continue;
            }
            if (!literal.site().cst.equals(literal.target().replace('/', '.'))
                    || !accessible(ctx, literal.owner(), target)
                    || ctx.isExcluded("classRenamer", literal.owner(), literal.method())) {
                if (literal.lookup()) {
                    ctx.keep().keepClass(literal.target());
                    kept++;
                }
                continue;
            }
            literal.site().cst = Type.getObjectType(target.name);
            literal.method().instructions.insert(literal.site(), new MethodInsnNode(Opcodes.INVOKEVIRTUAL,
                    "java/lang/Class", "getName", "()Ljava/lang/String;", false));
            literal.method().maxStack = Math.max(literal.method().maxStack, 1);
            rewritten.add(literal.site());
        }
        ctx.log().debug("reflectionLiterals: bound " + rewritten.size() + " class names, kept " + kept);
    }

    private static boolean accessible(ObfContext ctx, ClassNode from, ClassNode target) {
        // An optional class with missing parents must keep failing inside the lookup itself.
        if ((from.version & 0xFFFF) < Opcodes.V1_5 || !linkable(ctx, target.name)) {
            return false;
        }
        return (target.access & Opcodes.ACC_PUBLIC) != 0
                || packageOf(from.name).equals(packageOf(target.name));
    }

    private static boolean linkable(ObfContext ctx, String name) {
        ClassNode node = ctx.getClass(name);
        if (node == null) {
            return ctx.classPath().contains(name);
        }
        return (node.superName == null || linkable(ctx, node.superName))
                && node.interfaces.stream().allMatch(itf -> linkable(ctx, itf));
    }

    private static String packageOf(String name) {
        return name.substring(0, name.lastIndexOf('/') + 1);
    }
}
