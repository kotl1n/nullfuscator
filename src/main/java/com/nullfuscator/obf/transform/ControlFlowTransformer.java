package com.nullfuscator.obf.transform;

import com.nullfuscator.obf.core.ObfContext;
import com.nullfuscator.obf.core.Transformer;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.MethodNode;

import java.util.List;
import java.util.Random;

public final class ControlFlowTransformer implements Transformer {

    @Override
    public String id() {
        return "safeControlFlow";
    }

    @Override
    public String description() {
        return "opaque-predicate control-flow guards";
    }

    @Override
    public void transform(ObfContext ctx) {
        int level = Math.max(1, Math.min(3, ctx.config().section(id()).getInt("level", 1)));
        Random rnd = ctx.random();
        int methods = 0;
        int inserted = 0;

        for (ClassNode cn : ctx.targets(id())) {
            for (MethodNode mn : cn.methods) {
                if (ctx.isExcluded(id(), cn, mn)) {
                    continue;
                }
                List<GuardPoints.Point> points = GuardPoints.pick(cn, mn, level * 2, rnd);
                for (GuardPoints.Point point : points) {
                    LabelNode next = new LabelNode();
                    InsnList guard = new InsnList();
                    GuardPoints.alwaysJump(guard, point, next, level >= 2, rnd);
                    GuardPoints.deadEnd(guard, rnd);
                    guard.add(next);
                    ctx.markScaffold(guard);
                    mn.instructions.insertBefore(point.insn(), guard);
                }
                inserted += points.size();
                methods += points.isEmpty() ? 0 : 1;
            }
        }

        ctx.log().debug("safeControlFlow: " + inserted + " guards across " + methods
                + " methods (level " + level + ")");
    }
}
