package com.nullfuscator.obf.core;

import com.nullfuscator.obf.transform.Remapping;
import com.nullfuscator.obf.util.NameGenerator;
import com.nullfuscator.obf.util.ObfLog;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.Opcodes;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;

public final class ObfContext implements AutoCloseable {

    private final Map<String, ClassNode> classes = new LinkedHashMap<>();
    private final Map<String, byte[]> resources = new LinkedHashMap<>();
    private final ObfConfig config;
    private final Random random;
    private final long seed;
    private final ObfLog log;
    private final NameGenerator names;
    private final ObfMapping mapping = new ObfMapping();
    private final Set<AbstractInsnNode> scaffold = Collections.newSetFromMap(new IdentityHashMap<>());
    private final Map<LdcInsnNode, StringStateBinding> stringStates = new IdentityHashMap<>();
    private final Set<String> dispersionCarriers = new HashSet<>();
    private final Map<String, String> originalNames = new LinkedHashMap<>();
    private final Map<MethodNode, String> originalMethods = new IdentityHashMap<>();
    private final Set<AbstractInsnNode> encodedNumbers =
            java.util.Collections.newSetFromMap(new IdentityHashMap<>());
    private final Set<MethodNode> aiHelpers =
            java.util.Collections.newSetFromMap(new IdentityHashMap<>());
    private final Set<MethodNode> inputMethods =
            java.util.Collections.newSetFromMap(new IdentityHashMap<>());
    private final Set<MethodNode> semanticCoreMethods =
            java.util.Collections.newSetFromMap(new IdentityHashMap<>());

    private final Set<String> storedResources = new HashSet<>();

    private ExemptMatcher hotPaths;
    private KeepPolicy keep;
    private ClassPathIndex classPath;
    private String entryPrefix = "";
    private boolean directoryEntries;
    private IntegrityPlan integrityPlan;
    private RunReport report;
    private long inputJarBytes;

    public ObfContext(ObfConfig config, long seed, ObfLog log, NameGenerator names) {
        this.config = config;
        this.seed = seed;
        this.random = new Random(seed);
        this.log = log;
        this.names = names;
    }

    public Collection<ClassNode> classes() {
        return classes.values();
    }

    public Map<String, ClassNode> classMap() {
        return classes;
    }

    public ClassNode getClass(String internalName) {
        return classes.get(internalName);
    }

    public void putClass(ClassNode cn) {
        classes.put(cn.name, cn);
    }

    public void removeClass(String internalName) {
        classes.remove(internalName);
    }

    public void reindex() {
        List<ClassNode> all = new ArrayList<>(classes.values());
        classes.clear();
        for (ClassNode cn : all) {
            classes.put(cn.name, cn);
        }
    }

    public List<ClassNode> snapshot() {
        return new ArrayList<>(classes.values());
    }

    public Map<String, byte[]> resources() {
        return resources;
    }

    public ObfConfig config() {
        return config;
    }

    private static final Set<String> DANGEROUS_FOR_MIXINS = Set.of(
            "fileCrasher", "antiDecompiler", "mangledJump", "fieldPacking",
            "fieldIndirection", "referenceHiding", "crossClassDispersion",
            "methodExtraction", "methodRelocation", "semanticCore",
            "semanticFabric", "releaseHardening", "runtimeIntegrity"
    );

    public static boolean isDangerousForMixins(String sectionId) {
        return DANGEROUS_FOR_MIXINS.contains(sectionId);
    }

    private Set<String> mixinPackagesCache;

    // Passes that make a class depend on generated carriers, sinks or guards.
    private static final Set<String> LINKS_CLASSES = Set.of("antiDebug", "crossClassDispersion",
            "exceptionReturn", "methodExtraction", "methodRelocation", "referenceHiding",
            "runtimeIntegrity", "semanticFabric");

    public boolean isExempt(String sectionId, ClassNode cn) {
        if (cn == null) {
            return true;
        }
        if (isMixin(cn) || isMixinPackage(cn.name)) {
            if (isDangerousForMixins(sectionId) || config.exemptMixins()) {
                return true;
            }
        }
        if (LINKS_CLASSES.contains(sectionId) && keep().isIsolated(originalName(cn.name))) {
            return true;
        }
        ExemptMatcher exempt = config.section(sectionId).exempt();
        return exempt.matches(cn.name) || exempt.matches(originalName(cn.name))
                || exempt.matchesAnnotations(cn, (MethodNode) null);
    }

    public Set<String> mixinPackages() {
        if (mixinPackagesCache != null) {
            return mixinPackagesCache;
        }
        Set<String> pkgs = new HashSet<>();
        for (Map.Entry<String, byte[]> entry : resources.entrySet()) {
            if (Remapping.isMixinConfig(entry.getKey(), entry.getValue())) {
                String p = Remapping.extractMixinPackage(entry.getValue());
                if (p != null && !p.isEmpty()) {
                    pkgs.add(p.replace('.', '/') + "/");
                }
            }
        }
        for (ClassNode cn : classes.values()) {
            if (isMixin(cn)) {
                int lastSlash = cn.name.lastIndexOf('/');
                if (lastSlash > 0) {
                    pkgs.add(cn.name.substring(0, lastSlash + 1));
                }
            }
        }
        mixinPackagesCache = pkgs;
        return pkgs;
    }

    public boolean isMixinPackage(String pkgOrClassName) {
        if (pkgOrClassName == null || pkgOrClassName.isEmpty()) {
            return false;
        }
        for (String mp : mixinPackages()) {
            if (pkgOrClassName.startsWith(mp)) {
                return true;
            }
        }
        return false;
    }

    public static boolean isMixin(ClassNode cn) {
        if (cn == null) {
            return false;
        }
        String marker = "Lorg/spongepowered/asm/mixin/Mixin;";
        return (cn.visibleAnnotations != null
                && cn.visibleAnnotations.stream().anyMatch(a -> marker.equals(a.desc)))
                || (cn.invisibleAnnotations != null
                && cn.invisibleAnnotations.stream().anyMatch(a -> marker.equals(a.desc)));
    }

    public String originalName(String name) {
        return originalNames.getOrDefault(name, name);
    }

    public void remapOriginalNames(Map<String, String> renames) {
        Map<String, String> updated = new LinkedHashMap<>();
        for (String name : classes.keySet()) {
            updated.put(renames.getOrDefault(name, name), originalName(name));
        }
        originalNames.clear();
        originalNames.putAll(updated);
    }

    public void transferMethodOrigins(ClassNode oldNode, ClassNode newNode) {
        int count = Math.min(oldNode.methods.size(), newNode.methods.size());
        for (int i = 0; i < count; i++) {
            MethodNode oldMethod = oldNode.methods.get(i);
            MethodNode newMethod = newNode.methods.get(i);
            transferInputMethod(oldMethod, newMethod);
            originalMethods.put(newMethod, originalMethods.getOrDefault(oldMethod,
                    oldMethod.name + oldMethod.desc));
        }
    }

    public IntegrityPlan integrityPlan() {
        return integrityPlan;
    }

    public void integrityPlan(IntegrityPlan plan) {
        integrityPlan = plan;
    }

    public List<ClassNode> targets(String sectionId) {
        ObfConfig.Section s = config.section(sectionId);
        List<ClassNode> out = new ArrayList<>();
        for (ClassNode cn : classes.values()) {
            boolean moduleInfo = "module-info".equals(cn.name)
                    || (cn.access & Opcodes.ACC_MODULE) != 0;
            if (!moduleInfo && !isExempt(sectionId, cn)) {
                out.add(cn);
            }
        }
        return out;
    }

    public boolean isModularJar() {
        ClassNode module = classes.get("module-info");
        if (module != null) {
            return true;
        }
        for (ClassNode cn : classes.values()) {
            if ((cn.access & Opcodes.ACC_MODULE) != 0) {
                return true;
            }
        }
        return false;
    }

    public Random random() {
        return random;
    }

    public long seed() {
        return seed;
    }

    public ObfLog log() {
        return log;
    }

    public NameGenerator names() {
        return names;
    }

    public ObfMapping mapping() {
        return mapping;
    }

    public RunReport report() {
        return report;
    }

    public void report(RunReport value) {
        report = value;
    }

    public long inputJarBytes() {
        return inputJarBytes;
    }

    public void inputJarBytes(long value) {
        inputJarBytes = value;
    }

    public String methodOrigin(ClassNode cn, MethodNode mn) {
        return originalName(cn.name) + "#"
                + originalMethods.getOrDefault(mn, mn.name + mn.desc);
    }

    /** Numeric encoding is consumed by antiAI before the first remapping pass. */
    /**
     * Marks dispatch and guard code. It runs on every branch, so later passes protect it lightly
     * and spend their operation budgets on application code instead.
     */
    public void markScaffold(Iterable<AbstractInsnNode> instructions) {
        instructions.forEach(scaffold::add);
    }

    public boolean isScaffold(AbstractInsnNode instruction) {
        return scaffold.contains(instruction);
    }

    public void markEncodedNumber(AbstractInsnNode instruction) {
        encodedNumbers.add(instruction);
    }

    public boolean isEncodedNumber(AbstractInsnNode instruction) {
        return encodedNumbers.contains(instruction);
    }

    public void clearEncodedNumbers() {
        encodedNumbers.clear();
    }

    /** antiAI decoders form a call chain, so later passes must not expand them. */
    public void markAiHelper(MethodNode method) {
        aiHelpers.add(method);
    }

    public boolean isAiHelper(MethodNode method) {
        return aiHelpers.contains(method);
    }

    public boolean isInputMethod(MethodNode method) {
        if (hotPaths == null) {
            initializePolicies();
        }
        return inputMethods.contains(method);
    }

    public void transferInputMethod(MethodNode source, MethodNode target) {
        if (inputMethods.contains(source)) {
            inputMethods.add(target);
        }
    }

    public void markSemanticCoreMethod(MethodNode method) {
        semanticCoreMethods.add(method);
    }

    public boolean isSemanticCoreMethod(MethodNode method) {
        return semanticCoreMethods.contains(method);
    }

    public void initializePolicies() {
        if (hotPaths != null) {
            return;
        }
        hotPaths = new ExemptMatcher(config.section("hotPaths").getStringList("exclude"));
        for (ClassNode cn : classes.values()) {
            for (MethodNode mn : cn.methods) {
                originalMethods.putIfAbsent(mn, mn.name + mn.desc);
                inputMethods.add(mn);
            }
        }
        keep = KeepPolicy.analyze(this);
    }

    /** Hot paths use original class/method identities and survive class remapping. */
    public boolean isHotPath(ClassNode cn, MethodNode mn) {
        if (hotPaths == null) {
            initializePolicies();
        }
        String owner = originalName(cn.name);
        String[] origin = methodIdentity(mn);
        return hotPaths.matches(owner)
                || hotPaths.matchesMethod(owner, origin[0], origin[1])
                || hotPaths.matchesAnnotations(cn, mn);
    }

    /** True when a hot path or this section's own method/annotation exemptions cover the method. */
    public boolean isExcluded(String sectionId, ClassNode cn, MethodNode mn) {
        if (isHotPath(cn, mn)) {
            return true;
        }
        ExemptMatcher exempt = config.section(sectionId).exempt();
        String[] origin = methodIdentity(mn);
        return exempt.matchesMethod(originalName(cn.name), origin[0], origin[1])
                || exempt.matchesAnnotations(cn, mn);
    }

    private String[] methodIdentity(MethodNode mn) {
        String method = originalMethods.getOrDefault(mn, mn.name + mn.desc);
        int descriptor = method.indexOf('(');
        return new String[] { method.substring(0, descriptor), method.substring(descriptor) };
    }

    public KeepPolicy keep() {
        if (keep == null) {
            initializePolicies();
        }
        return keep;
    }

    public boolean keepsName(ClassNode cn) {
        return keep().keepsClass(cn, originalName(cn.name));
    }

    public boolean keepsParameters(ClassNode cn, MethodNode mn) {
        String[] origin = methodIdentity(mn);
        return keep().keepsParameters(originalName(cn.name), origin[0], origin[1]);
    }

    /** Covers {@code keep.names}, reflective lookups and the section's own exemptions. */
    public boolean keepsName(String sectionId, ClassNode cn, MethodNode mn) {
        String owner = originalName(cn.name);
        String[] origin = methodIdentity(mn);
        ExemptMatcher exempt = config.section(sectionId).exempt();
        return keep().keepsMethod(cn, mn, owner, origin[0], origin[1])
                || exempt.matchesMethod(owner, origin[0], origin[1])
                || exempt.matchesAnnotations(cn, mn);
    }

    public boolean keepsName(String sectionId, ClassNode cn, FieldNode fn) {
        String owner = originalName(cn.name);
        ExemptMatcher exempt = config.section(sectionId).exempt();
        return keep().keepsField(cn, fn, owner)
                || exempt.matchesField(owner, fn.name, fn.desc)
                || exempt.matchesAnnotations(cn, fn);
    }

    /** JDK, configured dependencies and archives nested in the input. */
    public ClassPathIndex classPath() {
        if (classPath == null) {
            List<byte[]> nested = new ArrayList<>();
            for (Map.Entry<String, byte[]> entry : resources.entrySet()) {
                if (entry.getKey().endsWith(".jar")) {
                    nested.add(entry.getValue());
                }
            }
            classPath = new ClassPathIndex(config.libs(), nested);
        }
        return classPath;
    }

    /** Directory that holds application classes: empty for plain JARs, BOOT-INF/classes/ and similar. */
    public String entryPrefix() {
        return entryPrefix;
    }

    /** True when the input lists its directories; class path scanners rely on those entries. */
    boolean directoryEntries() {
        return directoryEntries;
    }

    void directoryEntries(boolean value) {
        directoryEntries = value;
    }

    void entryPrefix(String value) {
        entryPrefix = value;
    }

    Set<String> storedResources() {
        return storedResources;
    }

    @Override
    public void close() throws java.io.IOException {
        if (classPath != null) {
            classPath.close();
            classPath = null;
        }
    }

    public boolean isHotClass(ClassNode cn) {
        if (hotPaths == null) {
            initializePolicies();
        }
        return hotPaths.matches(originalName(cn.name))
                || hotPaths.matchesAnnotations(cn, (MethodNode) null);
    }

    public void markDispersionCarrier(ClassNode cn) {
        dispersionCarriers.add(cn.name);
    }

    public boolean isDispersionCarrier(ClassNode cn) {
        return cn != null && dispersionCarriers.contains(cn.name);
    }

    public void remapDispersionCarriers(Map<String, String> classMap) {
        Set<String> remapped = new HashSet<>();
        for (String oldName : dispersionCarriers) {
            remapped.add(classMap.getOrDefault(oldName, oldName));
        }
        dispersionCarriers.clear();
        dispersionCarriers.addAll(remapped);
    }

    public void bindStringState(LdcInsnNode site, int stateVar, int encodedState) {
        stringStates.put(site, new StringStateBinding(stateVar, encodedState));
    }

    public StringStateBinding stringState(LdcInsnNode site) {
        return stringStates.get(site);
    }

    public record StringStateBinding(int stateVar, int encodedState) {
    }
}