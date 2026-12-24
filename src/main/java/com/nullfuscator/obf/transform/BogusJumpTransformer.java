package com.nullfuscator.obf.transform;

import com.nullfuscator.obf.core.ObfContext;
import com.nullfuscator.obf.core.Transformer;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.MethodNode;

import java.util.List;
import java.util.Random;

public final class BogusJumpTransformer implements Transformer {

    private static final int SITES_PER_METHOD = 3;

    @Override
    public String id() {
        return "mangledJump";
    }

    @Override
    public String description() {
        return "bogus GOTO indirection + junk islands";
    }

    @Override
    public void transform(ObfContext ctx) {
        Random rnd = ctx.random();
        int methods = 0;
        int islands = 0;

        for (ClassNode cn : ctx.targets(id())) {
            for (MethodNode mn : cn.methods) {
                if (ctx.isExcluded(id(), cn, mn)) {
                    continue;
                }
                List<GuardPoints.Point> points = GuardPoints.pick(cn, mn, SITES_PER_METHOD, rnd);
                for (GuardPoints.Point point : points) {
                    LabelNode bridge = new LabelNode();
                    LabelNode island = new LabelNode();
                    LabelNode next = new LabelNode();
                    InsnList jump = new InsnList();
                    GuardPoints.alwaysJump(jump, point, bridge, true, rnd);
                    jump.add(island);
                    GuardPoints.deadEnd(jump, rnd);
                    jump.add(bridge);
                    // The second predicate gives the island a predecessor that also looks live.
                    GuardPoints.alwaysJump(jump, point, next, true, rnd);
                    jump.add(new JumpInsnNode(Opcodes.GOTO, island));
                    jump.add(next);
                    ctx.markScaffold(jump);
                    mn.instructions.insertBefore(point.insn(), jump);
                }
                islands += points.size();
                methods += points.isEmpty() ? 0 : 1;
            }
        }
        ctx.log().debug("mangledJump: " + islands + " junk islands across " + methods + " methods");
    }
}
