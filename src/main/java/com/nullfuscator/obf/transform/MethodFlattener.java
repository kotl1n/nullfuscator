package com.nullfuscator.obf.transform;

import com.nullfuscator.obf.core.Limits;
import com.nullfuscator.obf.core.ObfContext;
import com.nullfuscator.obf.util.OpaqueInts;
import com.nullfuscator.obf.util.OriginInterpreter;
import com.nullfuscator.obf.util.TypeVerifier;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.*;
import org.objectweb.asm.tree.analysis.Analyzer;
import org.objectweb.asm.tree.analysis.AnalyzerException;
import org.objectweb.asm.tree.analysis.BasicValue;
import org.objectweb.asm.tree.analysis.Frame;
import org.objectweb.asm.tree.analysis.SourceValue;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * Flattens one method. Blocks entered with an empty stack are reached through the dispatcher;
 * exception handlers and blocks that receive stack values keep direct edges.
 *
 * <p>Every local is live at the dispatcher, so a slot must hold one verifier type for the whole
 * method. Slots that the compiler reused are split by type first.
 */
final class MethodFlattener {

    private static final Type NULL = Type.getObjectType("null");
    private static final int MAX_LOCALS = 250;

    /** Maps a dispatch key to the stored state; every flavor is a bijection. */
    private record Encoding(int flavor, int key, int multiplier, int inverse, int rotation) {

        static Encoding random(Random rnd) {
            int multiplier = rnd.nextInt() | 1;
            int inverse = multiplier;
            for (int i = 0; i < 5; i++) {
                inverse *= 2 - multiplier * inverse;
            }
            return new Encoding(rnd.nextInt(3), rnd.nextInt(), multiplier, inverse, 1 + rnd.nextInt(31));
        }

        int encode(int value) {
            return switch (flavor) {
                case 0 -> Integer.rotateLeft(value ^ key, rotation);
                case 1 -> (value - key) * inverse;
                default -> {
                    int mixed = (value ^ key) * inverse;
                    yield mixed ^ (mixed >>> 16);
                }
            };
        }

        void decode(InsnList out, int local) {
            out.add(new VarInsnNode(Opcodes.ILOAD, local));
            switch (flavor) {
                case 0 -> {
                    out.add(OpaqueInts.push(rotation));
                    out.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Integer",
                            "rotateRight", "(II)I", false));
                    out.add(OpaqueInts.push(key));
                    out.add(new InsnNode(Opcodes.IXOR));
                }
                case 1 -> {
                    out.add(OpaqueInts.push(multiplier));
                    out.add(new InsnNode(Opcodes.IMUL));
                    out.add(OpaqueInts.push(key));
                    out.add(new InsnNode(Opcodes.IADD));
                }
                default -> {
                    out.add(new InsnNode(Opcodes.DUP));
                    out.add(OpaqueInts.push(16));
                    out.add(new InsnNode(Opcodes.IUSHR));
                    out.add(new InsnNode(Opcodes.IXOR));
                    out.add(OpaqueInts.push(multiplier));
                    out.add(new InsnNode(Opcodes.IMUL));
                    out.add(OpaqueInts.push(key));
                    out.add(new InsnNode(Opcodes.IXOR));
                }
            }
        }
    }

    private static final class Block {
        final int start;
        final int end;
        int last = -1;
        boolean dispatched;
        int state;
        final LabelNode enter = new LabelNode();
        final LabelNode exit = new LabelNode();

        Block(int start, int end) {
            this.start = start;
            this.end = end;
        }
    }

    private final ObfContext ctx;
    private final ClassNode cn;
    private final MethodNode mn;
    private final Random rnd;
    private final boolean referenceLocals;
    private final int bindStringsPercent;
    private final TypeVerifier verifier;

    private AbstractInsnNode[] code;
    private final Map<AbstractInsnNode, Integer> index = new IdentityHashMap<>();
    private Frame<BasicValue>[] types;
    private Frame<SourceValue>[] origins;
    // Block that execution reaches at an instruction index; label-only blocks resolve to the next one.
    private final Map<Integer, Block> entries = new HashMap<>();
    private final List<Block> blocks = new ArrayList<>();

    private final Map<AbstractInsnNode, AbstractInsnNode> webs = new IdentityHashMap<>();
    private final Map<AbstractInsnNode, InsnList> replacements = new IdentityHashMap<>();
    private final InsnList initializers = new InsnList();
    private final Map<LdcInsnNode, Integer> boundStrings = new LinkedHashMap<>();
    private final List<AbstractInsnNode> scaffold = new ArrayList<>();
    private int stateLocal;

    MethodFlattener(ObfContext ctx, ClassNode cn, MethodNode mn, Random rnd,
                    boolean referenceLocals, int bindStringsPercent) {
        this.ctx = ctx;
        this.cn = cn;
        this.mn = mn;
        this.rnd = rnd;
        this.referenceLocals = referenceLocals;
        this.bindStringsPercent = bindStringsPercent;
        this.verifier = new TypeVerifier(ctx);
    }

    /** Returns false and leaves the method untouched when it cannot be flattened. */
    boolean flatten() throws AnalyzerException {
        code = mn.instructions.toArray();
        for (int i = 0; i < code.length; i++) {
            index.put(code[i], i);
            int opcode = code[i].getOpcode();
            // The JIT gives up on methods whose lock depth differs between dispatcher entries.
            if (opcode == Opcodes.JSR || opcode == Opcodes.RET
                    || opcode == Opcodes.MONITORENTER || opcode == Opcodes.MONITOREXIT) {
                return false;
            }
        }
        types = new Analyzer<>(verifier).analyzeAndComputeMaxs(cn.name, mn);
        origins = new Analyzer<>(new OriginInterpreter()).analyzeAndComputeMaxs(cn.name, mn);
        if (!findBlocks() || !splitLocals()) {
            return false;
        }

        InsnList out = new InsnList();
        List<TryCatchBlockNode> handlers = emit(out);
        if (out.size() > Limits.MAX_GROW_INSNS) {
            return false;
        }

        MethodNode probe = new MethodNode(Opcodes.ASM9, mn.access, mn.name, mn.desc, null, null);
        probe.instructions = out;
        probe.tryCatchBlocks = handlers;
        new Analyzer<>(verifier).analyzeAndComputeMaxs(cn.name, probe);

        mn.instructions = out;
        mn.tryCatchBlocks = handlers;
        mn.maxLocals = probe.maxLocals;
        mn.maxStack = probe.maxStack;
        // Debug tables describe slots and ranges that no longer exist.
        mn.localVariables = null;
        mn.visibleLocalVariableAnnotations = null;
        mn.invisibleLocalVariableAnnotations = null;
        ctx.markScaffold(scaffold);
        boundStrings.forEach((site, state) -> ctx.bindStringState(site, stateLocal, state));
        return true;
    }

    private boolean findBlocks() {
        TreeSet<Integer> leaders = new TreeSet<>(Set.of(0));
        for (int i = 0; i < code.length; i++) {
            AbstractInsnNode insn = code[i];
            if (insn instanceof JumpInsnNode jump) {
                leaders.add(index.get(jump.label));
            } else if (insn instanceof TableSwitchInsnNode table) {
                leaders.add(index.get(table.dflt));
                table.labels.forEach(label -> leaders.add(index.get(label)));
            } else if (insn instanceof LookupSwitchInsnNode lookup) {
                leaders.add(index.get(lookup.dflt));
                lookup.labels.forEach(label -> leaders.add(index.get(label)));
            } else if (!isExit(insn.getOpcode())) {
                continue;
            }
            leaders.add(i + 1);
        }
        for (TryCatchBlockNode block : mn.tryCatchBlocks) {
            leaders.add(index.get(block.start));
            leaders.add(index.get(block.end));
            leaders.add(index.get(block.handler));
        }
        leaders.remove(code.length);

        List<Integer> starts = new ArrayList<>(leaders);
        Block next = null;
        for (int b = starts.size() - 1; b >= 0; b--) {
            int start = starts.get(b);
            Block block = new Block(start, b + 1 < starts.size() ? starts.get(b + 1) : code.length);
            int first = -1;
            for (int i = block.start; i < block.end; i++) {
                if (code[i].getOpcode() >= 0) {
                    first = first < 0 ? i : first;
                    block.last = i;
                }
            }
            if (first >= 0) {
                next = null;
                if (types[first] != null) {
                    block.dispatched = types[first].getStackSize() == 0;
                    blocks.add(0, block);
                    next = block;
                }
            }
            entries.put(start, next);
        }
        return blocks.size() >= 3 && blocks.stream().filter(block -> block.dispatched).count() >= 2
                && blocks.get(0).dispatched;
    }

    // ---- locals

    private AbstractInsnNode root(AbstractInsnNode definition) {
        AbstractInsnNode parent = webs.getOrDefault(definition, definition);
        while (parent != definition) {
            definition = parent;
            parent = webs.getOrDefault(definition, definition);
        }
        return definition;
    }

    private AbstractInsnNode join(Iterable<AbstractInsnNode> definitions) {
        AbstractInsnNode result = null;
        for (AbstractInsnNode definition : definitions) {
            AbstractInsnNode root = root(definition);
            if (result == null) {
                result = root;
            } else if (root != result) {
                webs.put(root, result);
            }
        }
        return result;
    }

    private static final class Web {
        final Set<Type> types = new HashSet<>();
        int parameter = -1;
        boolean used;
        int slot = -1;
    }

    /** Gives each group of connected definitions and uses a slot that never changes its type. */
    private boolean splitLocals() {
        for (int i = 0; i < code.length; i++) {
            if (types[i] == null) {
                continue;
            }
            if (code[i] instanceof IincInsnNode increment) {
                List<AbstractInsnNode> all = new ArrayList<>(origins[i].getLocal(increment.var).insns);
                all.add(increment);
                join(all);
            } else if (code[i] instanceof VarInsnNode variable && isLoad(variable)) {
                join(origins[i].getLocal(variable.var).insns);
            }
        }

        Map<AbstractInsnNode, Web> result = new IdentityHashMap<>();
        Map<String, Integer> slots = new HashMap<>();
        int nextLocal = (mn.access & Opcodes.ACC_STATIC) == 0 ? 1 : 0;
        Map<Integer, Type> parameters = new HashMap<>();
        if (nextLocal == 1) {
            parameters.put(0, Type.getObjectType(cn.name));
        }
        for (Type type : Type.getArgumentTypes(mn.desc)) {
            parameters.put(nextLocal, type);
            nextLocal += type.getSize();
        }

        for (int i = 0; i < code.length; i++) {
            if (types[i] == null) {
                continue;
            }
            if (code[i] instanceof VarInsnNode variable && !isLoad(variable)) {
                Type type = types[i].getStack(types[i].getStackSize() - 1).getType();
                if (storesUninitialized(i, type)) {
                    return false;
                }
                result.computeIfAbsent(root(variable), key -> new Web()).types.add(type);
            } else if (code[i] instanceof VarInsnNode || code[i] instanceof IincInsnNode) {
                int local = code[i] instanceof VarInsnNode v ? v.var : ((IincInsnNode) code[i]).var;
                for (AbstractInsnNode source : origins[i].getLocal(local).insns) {
                    Web web = result.computeIfAbsent(root(source), key -> new Web());
                    web.used = true;
                    int parameter = OriginInterpreter.parameterSlot(source);
                    if (parameter >= 0) {
                        web.parameter = parameter;
                        web.types.add(verifierType(parameters.get(parameter)));
                    }
                }
            }
        }
        parameters.forEach((slot, type) -> slots.put(slot + ":" + verifierType(type), slot));
        for (Web web : result.values()) {
            // A parameter that is overwritten with another type no longer has one type to share.
            if (web.parameter >= 0 && web.types.stream().filter(type -> !type.equals(NULL)).count() > 1) {
                slots.remove(web.parameter + ":" + verifierType(parameters.get(web.parameter)));
            }
        }

        for (int i = 0; i < code.length; i++) {
            if (types[i] == null) {
                continue;
            }
            int local;
            AbstractInsnNode definition;
            if (code[i] instanceof IincInsnNode increment) {
                local = increment.var;
                definition = increment;
            } else if (code[i] instanceof VarInsnNode variable) {
                local = variable.var;
                definition = isLoad(variable)
                        ? origins[i].getLocal(local).insns.iterator().next() : variable;
            } else {
                continue;
            }
            Web web = result.get(root(definition));
            Set<Type> known = new HashSet<>(web.types);
            known.remove(NULL);
            if (web.slot < 0 && web.used && !known.isEmpty()) {
                boolean mixed = known.size() > 1;
                Type type = known.iterator().next();
                if (isReference(type) && !referenceLocals && web.parameter < 0) {
                    return false;
                }
                // The compiler never kept two of these alive at once, so equal types may share a slot.
                String key = local + ":" + (mixed ? "mixed" : type);
                if (web.parameter >= 0) {
                    web.slot = web.parameter;
                } else if (slots.containsKey(key)) {
                    web.slot = slots.get(key);
                } else {
                    web.slot = nextLocal;
                    nextLocal += type.getSize();
                    slots.put(key, web.slot);
                    initialize(type, web.slot);
                }
            }
            if (!rewriteLocal(i, web, known.size() > 1)) {
                return false;
            }
        }
        stateLocal = nextLocal;
        return nextLocal < MAX_LOCALS;
    }

    private void initialize(Type type, int slot) {
        int constant = switch (type.getSort()) {
            case Type.INT -> Opcodes.ICONST_0;
            case Type.FLOAT -> Opcodes.FCONST_0;
            case Type.LONG -> Opcodes.LCONST_0;
            case Type.DOUBLE -> Opcodes.DCONST_0;
            default -> Opcodes.ACONST_NULL;
        };
        initializers.add(new InsnNode(constant));
        initializers.add(new VarInsnNode(type.getOpcode(Opcodes.ISTORE), slot));
    }

    private boolean rewriteLocal(int i, Web web, boolean mixed) {
        InsnList replacement = new InsnList();
        if (code[i] instanceof IincInsnNode increment) {
            replacement.add(new IincInsnNode(web.slot, increment.incr));
        } else {
            VarInsnNode variable = (VarInsnNode) code[i];
            if (!isLoad(variable)) {
                boolean wide = variable.getOpcode() == Opcodes.LSTORE || variable.getOpcode() == Opcodes.DSTORE;
                replacement.add(web.slot >= 0 ? new VarInsnNode(variable.getOpcode(), web.slot)
                        : new InsnNode(wide ? Opcodes.POP2 : Opcodes.POP));
            } else if (variable.getOpcode() != Opcodes.ALOAD) {
                replacement.add(new VarInsnNode(variable.getOpcode(), web.slot));
            } else {
                Type seen = types[i].getLocal(variable.var).getType();
                if (seen.equals(NULL)) {
                    replacement.add(new InsnNode(Opcodes.ACONST_NULL));
                } else {
                    replacement.add(new VarInsnNode(Opcodes.ALOAD, web.slot));
                    // The verifier treats interface types as Object, so only classes need the cast.
                    if (mixed && !seen.getInternalName().equals("java/lang/Object") && !verifier.isInterface(seen)) {
                        if (!verifier.accessible(cn, seen)) {
                            return false;
                        }
                        replacement.add(new TypeInsnNode(Opcodes.CHECKCAST, seen.getInternalName()));
                    }
                }
            }
        }
        replacements.put(code[i], replacement);
        return true;
    }

    // An object may not reach the dispatcher between NEW and its constructor call.
    private boolean storesUninitialized(int store, Type type) {
        for (AbstractInsnNode source : origins[store].getStack(origins[store].getStackSize() - 1).insns) {
            if (source.getOpcode() != Opcodes.NEW) {
                continue;
            }
            boolean constructed = false;
            for (int i = index.get(source); i < store; i++) {
                constructed |= code[i] instanceof MethodInsnNode call && call.name.equals("<init>")
                        && call.owner.equals(type.getInternalName());
            }
            if (!constructed) {
                return true;
            }
        }
        return false;
    }

    private static Type verifierType(Type type) {
        return switch (type.getSort()) {
            case Type.BOOLEAN, Type.BYTE, Type.CHAR, Type.SHORT -> Type.INT_TYPE;
            default -> type;
        };
    }

    // ---- code

    private List<TryCatchBlockNode> emit(InsnList out) {
        List<Block> dispatched = new ArrayList<>(blocks.stream().filter(block -> block.dispatched).toList());
        Encoding encoding = Encoding.random(rnd);
        int keys = dispatched.size() + 2 + rnd.nextInt(4);
        boolean dense = dispatched.size() > 8;
        TreeMap<Integer, LabelNode> cases = new TreeMap<>();
        List<Integer> free = new ArrayList<>();
        int base = rnd.nextInt(1 << 20);
        while (free.size() < keys) {
            int key = dense ? base + free.size() : rnd.nextInt();
            if (!free.contains(key)) {
                free.add(key);
            }
        }
        Collections.shuffle(free, rnd);
        for (int i = 0; i < keys; i++) {
            // Unused keys lead to real blocks: nothing marks them as unreachable.
            Block target = i < dispatched.size() ? dispatched.get(i) : pick(dispatched);
            cases.put(free.get(i), target.enter);
            if (i < dispatched.size()) {
                target.state = encoding.encode(free.get(i));
            }
        }

        LabelNode dispatch = new LabelNode();
        initializers.forEach(scaffold::add);
        out.add(initializers);
        InsnList head = new InsnList();
        head.add(OpaqueInts.push(blocks.get(0).state));
        head.add(new VarInsnNode(Opcodes.ISTORE, stateLocal));
        head.add(dispatch);
        encoding.decode(head, stateLocal);
        head.forEach(scaffold::add);
        out.add(head);
        LabelNode fallback = pick(dispatched).enter;
        LabelNode[] targets = cases.values().toArray(LabelNode[]::new);
        if (dense) {
            out.add(new TableSwitchInsnNode(cases.firstKey(), cases.lastKey(), fallback, targets));
        } else {
            out.add(new LookupSwitchInsnNode(fallback,
                    cases.keySet().stream().mapToInt(Integer::intValue).toArray(), targets));
        }

        List<Block> layout = new ArrayList<>(blocks);
        Collections.shuffle(layout, rnd);
        for (Block block : layout) {
            out.add(block.enter);
            emit(out, block, dispatch);
            out.add(block.exit);
        }
        return handlers(layout);
    }

    private Block pick(List<Block> from) {
        return from.get(rnd.nextInt(from.size()));
    }

    private void emit(InsnList out, Block block, LabelNode dispatch) {
        for (int i = block.start; i < block.end; i++) {
            AbstractInsnNode insn = code[i];
            if (insn instanceof LineNumberNode line) {
                LabelNode position = new LabelNode();
                out.add(position);
                out.add(new LineNumberNode(line.line, position));
            } else if (insn.getOpcode() < 0 || insn instanceof JumpInsnNode
                    || insn instanceof TableSwitchInsnNode || insn instanceof LookupSwitchInsnNode) {
                continue;
            } else if (replacements.containsKey(insn)) {
                out.add(replacements.get(insn));
            } else {
                AbstractInsnNode copy = insn.clone(Map.of());
                out.add(copy);
                if (block.dispatched && copy instanceof LdcInsnNode ldc && ldc.cst instanceof String
                        && rnd.nextInt(100) < bindStringsPercent) {
                    boundStrings.put(ldc, block.state);
                }
            }
        }

        AbstractInsnNode last = code[block.last];
        if (isExit(last.getOpcode())) {
            return;
        }
        if (last instanceof JumpInsnNode jump) {
            Block target = entry(index.get(jump.label));
            if (jump.getOpcode() == Opcodes.GOTO) {
                follow(out, block, target, dispatch);
            } else if (target.dispatched) {
                LabelNode taken = new LabelNode();
                out.add(new JumpInsnNode(jump.getOpcode(), taken));
                follow(out, block, entry(block.end), dispatch);
                out.add(taken);
                follow(out, block, target, dispatch);
            } else {
                out.add(new JumpInsnNode(jump.getOpcode(), target.enter));
                follow(out, block, entry(block.end), dispatch);
            }
        } else if (last instanceof TableSwitchInsnNode table) {
            Map<Block, LabelNode> exits = new LinkedHashMap<>();
            LabelNode fallback = exit(exits, table.dflt);
            out.add(new TableSwitchInsnNode(table.min, table.max, fallback,
                    table.labels.stream().map(label -> exit(exits, label)).toArray(LabelNode[]::new)));
            followAll(out, block, exits, dispatch);
        } else if (last instanceof LookupSwitchInsnNode lookup) {
            Map<Block, LabelNode> exits = new LinkedHashMap<>();
            LabelNode fallback = exit(exits, lookup.dflt);
            out.add(new LookupSwitchInsnNode(fallback, lookup.keys.stream().mapToInt(Integer::intValue).toArray(),
                    lookup.labels.stream().map(label -> exit(exits, label)).toArray(LabelNode[]::new)));
            followAll(out, block, exits, dispatch);
        } else {
            follow(out, block, entry(block.end), dispatch);
        }
    }

    private Block entry(int position) {
        Block block = entries.get(position);
        if (block == null) {
            throw new IllegalStateException("no code at " + position);
        }
        return block;
    }

    private LabelNode exit(Map<Block, LabelNode> exits, LabelNode original) {
        Block target = entry(index.get(original));
        return target.dispatched ? exits.computeIfAbsent(target, key -> new LabelNode()) : target.enter;
    }

    private void followAll(InsnList out, Block from, Map<Block, LabelNode> exits, LabelNode dispatch) {
        exits.forEach((target, label) -> {
            out.add(label);
            follow(out, from, target, dispatch);
        });
    }

    private void follow(InsnList out, Block from, Block target, LabelNode dispatch) {
        if (!target.dispatched) {
            out.add(new JumpInsnNode(Opcodes.GOTO, target.enter));
            return;
        }
        InsnList update = new InsnList();
        // Only a dispatched block knows which state it was entered with.
        int form = from.dispatched ? rnd.nextInt(3) : 2;
        if (form < 2) {
            update.add(new VarInsnNode(Opcodes.ILOAD, stateLocal));
            update.add(OpaqueInts.push(form == 0 ? from.state ^ target.state : target.state - from.state));
            update.add(new InsnNode(form == 0 ? Opcodes.IXOR : Opcodes.IADD));
        } else {
            update.add(OpaqueInts.push(target.state));
        }
        update.add(new VarInsnNode(Opcodes.ISTORE, stateLocal));
        update.add(new JumpInsnNode(Opcodes.GOTO, dispatch));
        update.forEach(scaffold::add);
        out.add(update);
    }

    /** Repeats each handler for the blocks it covered; the original order decides precedence. */
    private List<TryCatchBlockNode> handlers(List<Block> layout) {
        List<TryCatchBlockNode> result = new ArrayList<>();
        for (TryCatchBlockNode original : mn.tryCatchBlocks) {
            int start = index.get(original.start);
            int end = index.get(original.end);
            Block handler = entries.get(index.get(original.handler));
            if (handler == null) {
                continue;
            }
            Block first = null;
            Block previous = null;
            for (Block block : layout) {
                boolean covered = block.start >= start && block.end <= end;
                if (!covered && first != null) {
                    result.add(new TryCatchBlockNode(first.enter, previous.exit, handler.enter, original.type));
                    first = null;
                } else if (covered && first == null) {
                    first = block;
                }
                previous = block;
            }
            if (first != null) {
                result.add(new TryCatchBlockNode(first.enter, previous.exit, handler.enter, original.type));
            }
        }
        return result;
    }

    private static boolean isLoad(VarInsnNode insn) {
        return insn.getOpcode() >= Opcodes.ILOAD && insn.getOpcode() <= Opcodes.ALOAD;
    }

    private static boolean isReference(Type type) {
        return type.getSort() == Type.OBJECT || type.getSort() == Type.ARRAY;
    }

    private static boolean isExit(int opcode) {
        return opcode >= Opcodes.IRETURN && opcode <= Opcodes.RETURN || opcode == Opcodes.ATHROW;
    }
}
