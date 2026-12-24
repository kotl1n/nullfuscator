package com.nullfuscator.obf.transform;

import com.nullfuscator.obf.core.ObfContext;
import com.nullfuscator.obf.core.Transformer;
import com.nullfuscator.obf.util.OpaqueInts;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LookupSwitchInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TableSwitchInsnNode;

import java.util.List;
import java.util.Random;

public final class SwitchFlowTransformer implements Transformer {

    private static final int SITES_PER_METHOD = 2;

    @Override
    public String id() {
        return "flowSwitch";
    }

    @Override
    public String description() {
        return "opaque-key switch dispatch";
    }

    @Override
    public void transform(ObfContext ctx) {
        Random rnd = ctx.random();
        int methods = 0;
        int switches = 0;

        for (ClassNode cn : ctx.targets(id())) {
            for (MethodNode mn : cn.methods) {
                if (ctx.isExcluded(id(), cn, mn)) {
                    continue;
                }
                List<GuardPoints.Point> points = GuardPoints.pick(cn, mn, SITES_PER_METHOD, rnd);
                for (GuardPoints.Point point : points) {
                    InsnList wrapper = wrapper(point, rnd);
                    ctx.markScaffold(wrapper);
                    mn.instructions.insertBefore(point.insn(), wrapper);
                }
                switches += points.size();
                methods += points.isEmpty() ? 0 : 1;
            }
        }

        ctx.log().debug("flowSwitch: " + switches + " switch wrappers across "
                + methods + " methods");
    }

    private static InsnList wrapper(GuardPoints.Point point, Random rnd) {
        int cases = 3 + rnd.nextInt(3);
        int chosen = rnd.nextInt(cases);
        LabelNode next = new LabelNode();
        LabelNode junk = new LabelNode();
        LabelNode[] labels = new LabelNode[cases];
        int[] keys = new int[cases];
        boolean dense = rnd.nextBoolean();
        int key = dense ? 0 : rnd.nextInt(20);
        for (int i = 0; i < cases; i++) {
            labels[i] = i == chosen ? next : junk;
            keys[i] = key;
            key += dense ? 1 : 1 + rnd.nextInt(7);
        }

        InsnList out = new InsnList();
        out.add(OpaqueInts.push(keys[chosen]));
        if (point.local() >= 0) {
            OpaqueInts.zero(out, point.local(), rnd);
            out.add(new InsnNode(Opcodes.IADD));
        }
        out.add(dense ? new TableSwitchInsnNode(0, cases - 1, junk, labels)
                : new LookupSwitchInsnNode(junk, keys, labels));
        out.add(junk);
        GuardPoints.deadEnd(out, rnd);
        out.add(next);
        return out;
    }
}
