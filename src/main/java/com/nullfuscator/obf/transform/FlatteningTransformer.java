package com.nullfuscator.obf.transform;

import com.nullfuscator.obf.core.Limits;
import com.nullfuscator.obf.core.ObfContext;
import com.nullfuscator.obf.core.Transformer;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.analysis.AnalyzerException;

import java.util.Random;

public final class FlatteningTransformer implements Transformer {

    @Override
    public String id() {
        return "flatten";
    }

    @Override
    public String description() {
        return "flatten control flow into a switch dispatcher";
    }

    @Override
    public void transform(ObfContext ctx) {
        var section = ctx.config().section(id());
        int percent = Math.max(0, Math.min(100, section.getInt("percent", 100)));
        if (percent == 0) {
            return;
        }
        boolean referenceLocals = section.getBoolean("allowReferenceLocals", true);
        int bindStrings = Math.max(0, Math.min(100, section.getInt("bindStringsPercent", 25)));

        Random rnd = ctx.random();
        int candidates = 0;
        int flattened = 0;
        for (ClassNode cn : ctx.targets(id())) {
            for (MethodNode mn : cn.methods) {
                if (ctx.isExcluded(id(), cn, mn) || mn.instructions == null || mn.instructions.size() == 0
                        || (mn.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0
                        || mn.name.equals("<init>") || Limits.oversizeMethod(mn)
                        || rnd.nextInt(100) >= percent) {
                    continue;
                }
                candidates++;
                try {
                    if (new MethodFlattener(ctx, cn, mn, rnd, referenceLocals, bindStrings).flatten()) {
                        flattened++;
                    }
                } catch (RuntimeException | AnalyzerException e) {
                    // The flattener only commits a verified body, so the original is still intact.
                    ctx.log().debug("flatten: kept " + cn.name + "." + mn.name + ": " + e.getMessage());
                }
            }
        }
        ctx.log().debug("flatten: " + flattened + " methods flattened, "
                + (candidates - flattened) + " selected methods kept");
    }
}
