package com.nullfuscator.obf.core;

import com.nullfuscator.obf.util.OriginInterpreter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.*;
import org.objectweb.asm.tree.analysis.Analyzer;
import org.objectweb.asm.tree.analysis.AnalyzerException;
import org.objectweb.asm.tree.analysis.Frame;
import org.objectweb.asm.tree.analysis.SourceValue;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Names that must survive renaming: {@code keep.names} selectors, JNI classes, members looked up
 * reflectively by a string the bytecode shows, and classes named in configuration resources.
 * Every query uses original (input) names.
 */
public final class KeepPolicy {

    /** A string constant that names an input class; {@code lookup} when it reaches a class lookup. */
    public record ClassLiteral(ClassNode owner, MethodNode method, LdcInsnNode site, String target,
                               boolean lookup) {
    }

    private enum Kind { FIELD, METHOD, CLASS }

    private static final int RECEIVER = -1;
    private static final int UNKNOWN = -2;

    // Both numbers index the call's arguments; the class may also be RECEIVER or UNKNOWN.
    private record Lookup(Kind kind, int classArgument, int nameArgument) {
    }

    private static final Map<String, Lookup> LOOKUPS = new HashMap<>();
    private static final Set<String> GENERIC_READERS = Set.of("getGenericSuperclass",
            "getGenericInterfaces", "getTypeParameters", "getGenericType", "getGenericReturnType",
            "getGenericParameterTypes", "getGenericExceptionTypes");
    private static final Set<String> CONFIG_EXTENSIONS = Set.of(
            "xml", "properties", "yml", "yaml", "json", "toml", "conf", "factories", "imports");
    private static final Pattern QUALIFIED_NAME = Pattern.compile(
            "[\\p{L}_$][\\p{L}\\p{N}_$]*(?:\\.[\\p{L}_$][\\p{L}\\p{N}_$]*)+");

    static {
        for (String name : List.of("getField", "getDeclaredField")) {
            LOOKUPS.put("java/lang/Class." + name, new Lookup(Kind.FIELD, -1, 0));
        }
        for (String name : List.of("getMethod", "getDeclaredMethod")) {
            LOOKUPS.put("java/lang/Class." + name, new Lookup(Kind.METHOD, -1, 0));
        }
        for (String type : List.of("Integer", "Long")) {
            LOOKUPS.put("java/util/concurrent/atomic/Atomic" + type + "FieldUpdater.newUpdater",
                    new Lookup(Kind.FIELD, 0, 1));
        }
        LOOKUPS.put("java/util/concurrent/atomic/AtomicReferenceFieldUpdater.newUpdater",
                new Lookup(Kind.FIELD, 0, 2));
        for (String name : List.of("findVarHandle", "findStaticVarHandle", "findGetter", "findSetter",
                "findStaticGetter", "findStaticSetter")) {
            LOOKUPS.put("java/lang/invoke/MethodHandles$Lookup." + name, new Lookup(Kind.FIELD, 0, 1));
        }
        LOOKUPS.put("java/lang/Class.forName", new Lookup(Kind.CLASS, UNKNOWN, 0));
        LOOKUPS.put("java/lang/ClassLoader.loadClass", new Lookup(Kind.CLASS, UNKNOWN, 0));
        LOOKUPS.put("java/lang/invoke/MethodHandles$Lookup.findClass", new Lookup(Kind.CLASS, UNKNOWN, 0));
        for (String name : List.of("findVirtual", "findStatic", "findSpecial")) {
            LOOKUPS.put("java/lang/invoke/MethodHandles$Lookup." + name, new Lookup(Kind.METHOD, 0, 1));
        }
    }

    private final Set<String> classes = new HashSet<>();
    private final Set<String> packages = new HashSet<>();
    private final Map<String, Set<String>> fields = new HashMap<>();
    private final Map<String, Set<String>> methods = new HashMap<>();
    private final Set<String> anyField = new HashSet<>();
    private final Set<String> anyMethod = new HashSet<>();
    private final Set<String> signatures = new HashSet<>();
    private final Set<String> isolated = new HashSet<>();
    private final Set<String> hierarchies = new HashSet<>();
    private final Set<String> parameters = new HashSet<>();
    private final Set<String> resourceNames = new HashSet<>();
    private boolean frameworks;
    // Input methods that forward their own parameters to a lookup, keyed by owner.name+descriptor.
    private final Map<String, Lookup> wrappers = new HashMap<>();
    private final Map<LdcInsnNode, ClassLiteral> literals = new java.util.LinkedHashMap<>();
    private final Set<String> unresolved = new LinkedHashSet<>();
    private final ExemptMatcher selectors;

    private KeepPolicy(ExemptMatcher selectors) {
        this.selectors = selectors;
    }

    static KeepPolicy analyze(ObfContext ctx) {
        KeepPolicy policy = new KeepPolicy(
                new ExemptMatcher(ctx.config().section("keep").getStringList("names")));
        boolean renames = List.of("classRenamer", "methodRenamer", "fieldRenamer", "recordMetadata",
                        "fieldPacking", "methodExtraction").stream()
                .anyMatch(id -> ctx.config().section(id).enabled());
        if (renames) {
            Set<String> resourcePackages = resourcePackages(ctx);
            // A wrapper found in one round exposes its callers' constants in the next.
            int known;
            int round = 0;
            do {
                known = policy.wrappers.size();
                policy.unresolved.clear();
                for (ClassNode cn : ctx.classes()) {
                    for (MethodNode mn : cn.methods) {
                        if ((mn.access & Opcodes.ACC_NATIVE) != 0) {
                            // JNI derives the exported symbol from the class and method names.
                            policy.classes.add(cn.name);
                        } else if (policy.hasLookup(ctx, mn)) {
                            policy.inspect(ctx, cn, mn, resourcePackages);
                        }
                    }
                }
            } while (policy.wrappers.size() > known && ++round < 5);
            policy.collectMentions(ctx);
            policy.inspectResources(ctx);
        }
        // Signatures and parameter names matter to frameworks even when nothing is renamed.
        policy.frameworks = FrameworkRules.apply(ctx, policy);
        if (ctx.config().section("sourceStrip").getBoolean("stripSignatures", false)) {
            policy.collectSignatures(ctx);
        }
        return policy;
    }

    /**
     * True for classes requested from an explicit ClassLoader. Such a loader may see only that one
     * class, so it must not gain references to generated or unrelated classes.
     */
    public boolean isIsolated(String originalName) {
        return isolated.contains(originalName);
    }

    /** True when code reads this class's generic signatures through reflection. */
    public boolean keepsSignatures(String originalName) {
        return frameworks || signatures.contains(originalName);
    }

    /** True when a framework binds arguments of this method by parameter name. */
    public boolean keepsParameters(String originalOwner, String originalName, String originalDescriptor) {
        return parameters.contains(originalOwner + "." + originalName + originalDescriptor);
    }

    /** Packages whose subpackages must stay below them, because a framework scans the tree. */
    public Set<String> scannedPackages() {
        return Set.copyOf(hierarchies);
    }

    public boolean usesFrameworks() {
        return frameworks;
    }

    boolean namedInResources(String originalName) {
        return resourceNames.contains(originalName);
    }

    void keepHierarchy(String originalPrefix) {
        if (!originalPrefix.isEmpty()) {
            hierarchies.add(originalPrefix);
        }
    }

    void keepPackage(String originalPrefix) {
        packages.add(originalPrefix);
    }

    void keepMethod(String name) {
        anyMethod.add(name);
    }

    void keepMethod(String originalOwner, String name) {
        methods.computeIfAbsent(originalOwner, key -> new HashSet<>()).add(name);
    }

    void keepField(String originalOwner, String name) {
        fields.computeIfAbsent(originalOwner, key -> new HashSet<>()).add(name);
    }

    void keepParameters(String originalOwner, String name, String descriptor) {
        parameters.add(originalOwner + "." + name + descriptor);
    }

    public boolean keepsClass(ClassNode cn, String originalName) {
        return classes.contains(originalName) || selectors.matches(originalName)
                || selectors.matchesAnnotations(cn, (MethodNode) null);
    }

    public boolean keepsPackage(String originalPrefix) {
        return packages.contains(originalPrefix);
    }

    public boolean keepsMethod(ClassNode cn, MethodNode mn, String originalOwner, String originalName,
                               String originalDescriptor) {
        return anyMethod.contains(originalName)
                || methods.getOrDefault(originalOwner, Set.of()).contains(originalName)
                || selectors.matches(originalOwner)
                || selectors.matchesMethod(originalOwner, originalName, originalDescriptor)
                || selectors.matchesAnnotations(cn, mn);
    }

    public boolean keepsField(ClassNode cn, FieldNode fn, String originalOwner) {
        return anyField.contains(fn.name)
                || fields.getOrDefault(originalOwner, Set.of()).contains(fn.name)
                || selectors.matches(originalOwner)
                || selectors.matchesField(originalOwner, fn.name, fn.desc)
                || selectors.matchesAnnotations(cn, fn);
    }

    public void keepClass(String originalName) {
        classes.add(originalName);
    }

    /** Class names that can be rewritten to class constants, so the class stays renameable. */
    public List<ClassLiteral> classLiterals() {
        return List.copyOf(literals.values());
    }

    /** Methods whose reflective lookups use a name that is not visible in the bytecode. */
    public Set<String> unresolvedLookups() {
        return Set.copyOf(unresolved);
    }

    private boolean hasLookup(ObfContext ctx, MethodNode mn) {
        if (mn.instructions == null) {
            return false;
        }
        for (AbstractInsnNode insn : mn.instructions) {
            if (insn instanceof MethodInsnNode call && isLookup(ctx, call)) {
                return true;
            }
        }
        return false;
    }

    private boolean isLookup(ObfContext ctx, MethodInsnNode call) {
        return lookup(ctx, call) != null || isResourceLookup(call) || isBundleLookup(call);
    }

    private Lookup lookup(ObfContext ctx, MethodInsnNode call) {
        Lookup known = LOOKUPS.get(call.owner + "." + call.name);
        if (known != null) {
            // Class.forName(Module, String) puts the name second.
            return known.kind == Kind.CLASS && !call.desc.startsWith("(Ljava/lang/String;")
                    ? new Lookup(Kind.CLASS, UNKNOWN, 1) : known;
        }
        if (isLoadClass(call)) {
            return new Lookup(Kind.CLASS, UNKNOWN, 0);
        }
        if (wrappers.isEmpty()) {
            return null;
        }
        for (ClassNode node = ctx.getClass(call.owner); node != null; node = ctx.getClass(node.superName)) {
            Lookup wrapper = wrappers.get(node.name + "." + call.name + call.desc);
            if (wrapper != null) {
                return wrapper;
            }
            if (node.superName == null) {
                break;
            }
        }
        return null;
    }

    // The static owner is often a subclass such as URLClassLoader.
    private static boolean isLoadClass(MethodInsnNode call) {
        return call.name.equals("loadClass") && call.desc.equals("(Ljava/lang/String;)Ljava/lang/Class;");
    }

    private static boolean isResourceLookup(MethodInsnNode call) {
        return call.owner.equals("java/lang/Class")
                && (call.name.equals("getResource") || call.name.equals("getResourceAsStream"));
    }

    private static boolean isBundleLookup(MethodInsnNode call) {
        return call.owner.equals("java/util/ResourceBundle") && call.name.equals("getBundle");
    }

    private void inspect(ObfContext ctx, ClassNode cn, MethodNode mn, Set<String> resourcePackages) {
        Sources sources;
        try {
            sources = new Sources(cn, mn);
        } catch (AnalyzerException | RuntimeException e) {
            unresolved.add(cn.name + "#" + mn.name);
            return;
        }
        for (AbstractInsnNode insn : mn.instructions) {
            if (!(insn instanceof MethodInsnNode call) || !isLookup(ctx, call) || !sources.reachable(call)) {
                continue;
            }
            Lookup lookup = lookup(ctx, call);
            if (lookup != null && lookup.kind == Kind.CLASS) {
                keepClassName(ctx, cn, mn, call, lookup, sources);
            } else if (lookup != null) {
                keepMember(ctx, cn, mn, call, lookup, sources);
            } else if (isResourceLookup(call)) {
                keepResourcePackage(cn, call, sources, resourcePackages);
            } else if (isBundleLookup(call)) {
                for (AbstractInsnNode source : sources.argument(call, 0)) {
                    String bundle = string(source);
                    if (bundle != null) {
                        keepBundle(ctx, bundle.replace('.', '/'));
                    }
                }
            }
        }
    }

    private void keepClassName(ObfContext ctx, ClassNode cn, MethodNode mn, MethodInsnNode call,
                               Lookup lookup, Sources sources) {
        Set<AbstractInsnNode> origins = sources.argument(call, lookup.nameArgument);
        boolean known = !origins.isEmpty();
        for (AbstractInsnNode source : origins) {
            String name = string(source);
            if (name != null) {
                String target = name.replace('.', '/');
                if (ctx.getClass(target) != null) {
                    if (isLoadClass(call)) {
                        isolated.add(target);
                    }
                    literals.put((LdcInsnNode) source,
                            new ClassLiteral(cn, mn, (LdcInsnNode) source, target, true));
                }
            } else if (!forward(cn, mn, source, new Lookup(Kind.CLASS, UNKNOWN, 0))
                    && !isClassName(source)) {
                known = false;
            }
        }
        if (!known) {
            unresolved.add(cn.name + "#" + mn.name);
        }
    }

    // X.class.getName() already follows renaming.
    private static boolean isClassName(AbstractInsnNode source) {
        return source instanceof MethodInsnNode call && call.owner.equals("java/lang/Class")
                && call.name.equals("getName");
    }

    /** Registers the enclosing method as a wrapper when the looked-up name is its own parameter. */
    private boolean forward(ClassNode cn, MethodNode mn, AbstractInsnNode name, Lookup shape) {
        int nameArgument = Sources.parameter(mn, name);
        if (nameArgument < 0) {
            return false;
        }
        wrappers.putIfAbsent(cn.name + "." + mn.name + mn.desc,
                new Lookup(shape.kind, shape.classArgument, nameArgument));
        return true;
    }

    /**
     * Literals that merely mention a class, such as a name used to build a ".class" path. They are
     * bound when possible but never prevent renaming: a logger category is not a lookup.
     */
    private void collectMentions(ObfContext ctx) {
        for (ClassNode cn : ctx.classes()) {
            for (MethodNode mn : cn.methods) {
                if (mn.instructions == null) {
                    continue;
                }
                for (AbstractInsnNode insn : mn.instructions) {
                    String name = string(insn);
                    if (name != null && name.indexOf('.') > 0 && !literals.containsKey(insn)
                            && ctx.getClass(name.replace('.', '/')) != null) {
                        literals.put((LdcInsnNode) insn, new ClassLiteral(cn, mn, (LdcInsnNode) insn,
                                name.replace('.', '/'), false));
                    }
                }
            }
        }
    }

    private void collectSignatures(ObfContext ctx) {
        Set<String> readers = new HashSet<>();
        for (ClassNode cn : ctx.classes()) {
            for (MethodNode mn : cn.methods) {
                if (!readsGenerics(mn)) {
                    continue;
                }
                readers.add(cn.name);
                for (AbstractInsnNode insn : mn.instructions) {
                    if (insn.getOpcode() == Opcodes.NEW) {
                        signatures.add(((TypeInsnNode) insn).desc);
                    } else if (insn instanceof LdcInsnNode ldc && ldc.cst instanceof Type type
                            && type.getSort() == Type.OBJECT) {
                        signatures.add(type.getInternalName());
                    }
                }
            }
        }
        for (ClassNode cn : ctx.classes()) {
            // Super type tokens: the supertype inspects the type arguments its subclass was given.
            if (ownedHierarchy(ctx, cn.name).stream().anyMatch(readers::contains)
                    || cn.outerMethod != null && genericDependency(ctx, cn.superName)) {
                signatures.add(cn.name);
            }
        }
    }

    private static boolean readsGenerics(MethodNode mn) {
        if (mn.instructions == null) {
            return false;
        }
        for (AbstractInsnNode insn : mn.instructions) {
            if (insn instanceof MethodInsnNode call && GENERIC_READERS.contains(call.name)
                    && (call.owner.equals("java/lang/Class") || call.owner.startsWith("java/lang/reflect/"))) {
                return true;
            }
        }
        return false;
    }

    private static boolean genericDependency(ObfContext ctx, String name) {
        if (name == null || name.startsWith("java/") || ctx.getClass(name) != null) {
            return false;
        }
        ClassNode header = ctx.classPath().header(name);
        return header != null && header.signature != null;
    }

    private void keepMember(ObfContext ctx, ClassNode cn, MethodNode mn, MethodInsnNode call,
                            Lookup lookup, Sources sources) {
        Set<String> owners = new HashSet<>();
        boolean ownerKnown = true;
        Set<AbstractInsnNode> classSources = lookup.classArgument == UNKNOWN
                ? Set.of() : sources.argument(call, lookup.classArgument);
        for (AbstractInsnNode source : classSources) {
            String owner = classConstant(source, sources);
            if (owner == null) {
                ownerKnown = false;
            } else {
                owners.add(owner);
            }
        }
        ownerKnown &= !classSources.isEmpty();

        Set<AbstractInsnNode> names = sources.argument(call, lookup.nameArgument);
        boolean nameKnown = !names.isEmpty();
        for (AbstractInsnNode source : names) {
            String name = string(source);
            if (name == null) {
                int parameter = classSources.size() == 1
                        ? Sources.parameter(mn, classSources.iterator().next()) : UNKNOWN;
                nameKnown &= forward(cn, mn, source, new Lookup(lookup.kind, parameter, 0));
                continue;
            }
            if (!ownerKnown) {
                (lookup.kind == Kind.FIELD ? anyField : anyMethod).add(name);
                continue;
            }
            for (String owner : owners) {
                for (String type : ownedHierarchy(ctx, owner)) {
                    (lookup.kind == Kind.FIELD ? fields : methods)
                            .computeIfAbsent(type, key -> new HashSet<>()).add(name);
                }
            }
        }
        boolean external = ownerKnown && owners.stream().allMatch(owner -> ctx.getClass(owner) == null);
        if (!nameKnown && !external) {
            unresolved.add(cn.name + "#" + mn.name);
        }
    }

    // A relative resource name is resolved against the package of the class it is loaded through.
    private void keepResourcePackage(ClassNode cn, MethodInsnNode call, Sources sources,
                                     Set<String> resourcePackages) {
        boolean absolute = true;
        Set<AbstractInsnNode> names = sources.argument(call, 0);
        for (AbstractInsnNode source : names) {
            String name = string(source);
            absolute &= name != null && name.startsWith("/");
        }
        if (absolute && !names.isEmpty()) {
            return;
        }
        Set<String> owners = new HashSet<>(Set.of(cn.name));
        for (AbstractInsnNode source : sources.argument(call, -1)) {
            String owner = classConstant(source, sources);
            if (owner != null) {
                owners.add(owner);
            }
        }
        for (String owner : owners) {
            String prefix = owner.substring(0, owner.lastIndexOf('/') + 1);
            if (resourcePackages.contains(prefix)) {
                packages.add(prefix);
            }
        }
    }

    private void keepBundle(ObfContext ctx, String bundle) {
        for (ClassNode cn : ctx.classes()) {
            if (cn.name.equals(bundle) || cn.name.startsWith(bundle + "_")) {
                classes.add(cn.name);
            }
        }
    }

    private static Set<String> ownedHierarchy(ObfContext ctx, String name) {
        Set<String> result = new LinkedHashSet<>();
        List<String> queue = new ArrayList<>(List.of(name));
        for (int i = 0; i < queue.size(); i++) {
            ClassNode node = ctx.getClass(queue.get(i));
            if (node == null || !result.add(node.name)) {
                continue;
            }
            if (node.superName != null) {
                queue.add(node.superName);
            }
            queue.addAll(node.interfaces);
        }
        return result;
    }

    private static String classConstant(AbstractInsnNode source, Sources sources) {
        if (source instanceof LdcInsnNode ldc && ldc.cst instanceof Type type
                && type.getSort() == Type.OBJECT) {
            return type.getInternalName();
        }
        if (source instanceof MethodInsnNode call && call.owner.equals("java/lang/Class")
                && call.name.equals("forName") && call.desc.startsWith("(Ljava/lang/String;")) {
            Set<AbstractInsnNode> names = sources.argument(call, 0);
            String name = names.size() == 1 ? string(names.iterator().next()) : null;
            return name == null ? null : name.replace('.', '/');
        }
        return null;
    }

    private static String string(AbstractInsnNode insn) {
        return insn instanceof LdcInsnNode ldc && ldc.cst instanceof String value ? value : null;
    }

    private static Set<String> resourcePackages(ObfContext ctx) {
        Set<String> result = new HashSet<>();
        for (String path : ctx.resources().keySet()) {
            String relative = path.startsWith(ctx.entryPrefix())
                    ? path.substring(ctx.entryPrefix().length()) : path;
            // Nested directories count too: "icons/a.png" is still relative to the package.
            for (int slash = relative.lastIndexOf('/'); slash >= 0; slash = relative.lastIndexOf('/', slash - 1)) {
                result.add(relative.substring(0, slash + 1));
            }
            result.add("");
        }
        return result;
    }

    // Descriptors with a dedicated rewriter are skipped: their classes can still be renamed.
    private void inspectResources(ObfContext ctx) {
        for (Map.Entry<String, byte[]> entry : ctx.resources().entrySet()) {
            String path = entry.getKey();
            String leaf = path.substring(path.lastIndexOf('/') + 1).toLowerCase(Locale.ROOT);
            String extension = leaf.substring(leaf.lastIndexOf('.') + 1);
            if (!CONFIG_EXTENSIONS.contains(extension) || path.contains("META-INF/maven/")
                    || path.contains("META-INF/native-image/") || REWRITTEN.contains(leaf)
                    || extension.equals("json") && (path.startsWith("assets/") || path.startsWith("data/"))
                    || leaf.endsWith("refmap.json") || leaf.contains("mixins")) {
                continue;
            }
            Matcher names = QUALIFIED_NAME.matcher(new String(entry.getValue(), StandardCharsets.UTF_8));
            while (names.find()) {
                String name = names.group().replace('.', '/');
                if (ctx.getClass(name) != null) {
                    classes.add(name);
                    resourceNames.add(name);
                }
            }
        }
    }

    private static final Set<String> REWRITTEN = Set.of("plugin.yml", "paper-plugin.yml", "bungee.yml",
            "velocity-plugin.json", "fabric.mod.json");

    /** Traces a stack value back to the constants and calls that can produce it. */
    private static final class Sources {

        private final Map<AbstractInsnNode, Integer> index = new IdentityHashMap<>();
        private final Frame<SourceValue>[] frames;

        Sources(ClassNode owner, MethodNode method) throws AnalyzerException {
            int position = 0;
            for (AbstractInsnNode insn : method.instructions) {
                index.put(insn, position++);
            }
            frames = new Analyzer<>(new OriginInterpreter()).analyzeAndComputeMaxs(owner.name, method);
        }

        boolean reachable(AbstractInsnNode insn) {
            return frames[index.get(insn)] != null;
        }

        /** Producers of an argument, or of the receiver for -1; empty when one cannot be traced. */
        Set<AbstractInsnNode> argument(MethodInsnNode call, int argument) {
            Frame<SourceValue> frame = frames[index.get(call)];
            int first = frame.getStackSize() - Type.getArgumentCount(call.desc);
            Set<AbstractInsnNode> result = new LinkedHashSet<>();
            boolean known = trace(frame.getStack(first + argument), result, new HashSet<>());
            return known ? result : Set.of();
        }

        /** Argument index of the parameter a source stands for, RECEIVER for this, or UNKNOWN. */
        static int parameter(MethodNode mn, AbstractInsnNode source) {
            int slot = OriginInterpreter.parameterSlot(source);
            if (slot < 0) {
                return UNKNOWN;
            }
            int local = (mn.access & Opcodes.ACC_STATIC) != 0 ? 0 : 1;
            if (slot < local) {
                return RECEIVER;
            }
            Type[] arguments = Type.getArgumentTypes(mn.desc);
            for (int i = 0; i < arguments.length; i++) {
                if (local == slot) {
                    return i;
                }
                local += arguments[i].getSize();
            }
            return UNKNOWN;
        }

        private boolean trace(SourceValue value, Set<AbstractInsnNode> result, Set<AbstractInsnNode> seen) {
            if (value.insns.isEmpty()) {
                return false;
            }
            boolean known = true;
            for (AbstractInsnNode insn : value.insns) {
                if (!seen.add(insn)) {
                    continue;
                }
                int opcode = insn.getOpcode();
                if (OriginInterpreter.parameterSlot(insn) >= 0) {
                    result.add(insn);
                    continue;
                }
                Frame<SourceValue> frame = frames[index.get(insn)];
                if (insn instanceof VarInsnNode var && opcode == Opcodes.ALOAD) {
                    known &= trace(frame.getLocal(var.var), result, seen);
                } else if (opcode == Opcodes.ASTORE || opcode == Opcodes.DUP || opcode == Opcodes.CHECKCAST) {
                    known &= trace(frame.getStack(frame.getStackSize() - 1), result, seen);
                } else {
                    result.add(insn);
                }
            }
            return known;
        }
    }
}
