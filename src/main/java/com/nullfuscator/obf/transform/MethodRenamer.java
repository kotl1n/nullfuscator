package com.nullfuscator.obf.transform;

import com.nullfuscator.obf.core.ObfContext;
import com.nullfuscator.obf.core.Transformer;
import com.nullfuscator.obf.util.NameGenerator;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.commons.Remapper;
import org.objectweb.asm.tree.AnnotationNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodNode;

import java.util.*;

public final class MethodRenamer implements Transformer {

    private static final String[] DEFAULT_ALPHABET = { "I", "l1", "lI", "1l", "ll", "Il" };
    private static final String SEP = ".";
    private static final Set<String> PRESERVED_MIXIN_ANNOTATIONS = Set.of(
            "Lorg/spongepowered/asm/mixin/Shadow;",
            "Lorg/spongepowered/asm/mixin/Overwrite;",
            "Lorg/spongepowered/asm/mixin/gen/Accessor;",
            "Lorg/spongepowered/asm/mixin/gen/Invoker;"
    );

    @Override
    public String id() {
        return "methodRenamer";
    }

    @Override
    public String description() {
        return "rename private/static methods";
    }

    @Override
    public void transform(ObfContext ctx) {
        var section = ctx.config().section(id());
        int depth = Math.max(1, Math.min(32, section.getInt("depth", 8)));
        boolean renameVirtual = section.getBoolean("renameVirtual", false);
        boolean renamePublic = section.getBoolean("renamePublic", false);
        List<String> chars = section.getStringList("chars");
        String[] alphabet = chars.isEmpty() ? DEFAULT_ALPHABET : chars.toArray(new String[0]);
        NameGenerator gen = new NameGenerator(alphabet);

        Map<String, ClassNode> all = ctx.classMap();

        final Map<String, String> superOf = new HashMap<>();
        final Map<String, List<String>> ifacesOf = new HashMap<>();
        final Set<String> declaredMethods = new HashSet<>();
        for (ClassNode cn : all.values()) {
            if (cn.superName != null) {
                superOf.put(cn.name, cn.superName);
            }
            if (cn.interfaces != null && !cn.interfaces.isEmpty()) {
                ifacesOf.put(cn.name, cn.interfaces);
            }
            for (MethodNode mn : cn.methods) {
                declaredMethods.add(key(cn.name, mn.name, mn.desc));
                gen.reserve(mn.name);
            }
        }

        final Map<String, String> renameMethods = new HashMap<>();
        List<ClassNode> targets = ctx.targets(id());

        Set<String> targetOwners = new HashSet<>();
        for (ClassNode cn : targets) {
            targetOwners.add(cn.name);
        }

        Contracts contracts = new Contracts(ctx);
        int skippedLib = 0;
        for (ClassNode cn : targets) {
            if ((cn.access & Opcodes.ACC_ANNOTATION) != 0) {
                continue;
            }
            for (MethodNode mn : cn.methods) {
                if (!eligible(mn)) {
                    continue;
                }
                if (isEnumFactory(cn, mn)) {
                    continue;
                }
                if (isRecordAccessor(cn, mn)) {
                    continue;
                }
                if (cannotRenameMixinMethod(cn, mn) || ctx.keepsName(id(), cn, mn)) {
                    continue;
                }
                if (contracts.inherited(cn.name).covers(mn)) {
                    skippedLib++;
                    continue;
                }

                String nm = gen.nextRandom(ctx.random(), depth);
                renameMethods.put(key(cn.name, mn.name, mn.desc), nm);
                ctx.mapping().recordMethod(cn.name, mn.name, mn.desc, nm);
            }
        }

        int virtualRenamed = 0;
        if (renameVirtual) {
            Map<String, List<Decl>> groups = new HashMap<>();
            for (ClassNode cn : all.values()) {
                for (MethodNode mn : cn.methods) {
                    if (!virtualCandidate(mn)) {
                        continue;
                    }
                    groups.computeIfAbsent(mn.name + SEP + mn.desc, k -> new ArrayList<>())
                            .add(new Decl(cn, mn));
                }
            }

            for (List<Decl> group : groups.values()) {
                boolean safe = true;
                for (Decl d : group) {
                    ClassNode cn = d.owner();
                    MethodNode mn = d.method();
                    if (!targetOwners.contains(cn.name)
                            || (cn.access & Opcodes.ACC_ANNOTATION) != 0
                            || isRecordAccessor(cn, mn)
                            || cannotRenameMixinMethod(cn, mn)
                            || (!renamePublic && (mn.access & Opcodes.ACC_PUBLIC) != 0)
                            || ctx.keepsName(id(), cn, mn)
                            || contracts.reachable(cn.name).covers(mn)) {
                        safe = false;
                        break;
                    }
                }
                if (!safe) {
                    continue;
                }

                String mapped = gen.nextRandom(ctx.random(), depth);
                for (Decl d : group) {
                    renameMethods.put(key(d.owner().name, d.method().name, d.method().desc), mapped);
                    ctx.mapping().recordMethod(d.owner().name, d.method().name, d.method().desc, mapped);
                    virtualRenamed++;
                }
            }
        }

        if (renameMethods.isEmpty()) {
            ctx.log().debug("methodRenamer: no eligible methods (depth=" + depth
                    + ", skippedForLibrary=" + skippedLib + ")");
            return;
        }

        Remapping.applyRemap(ctx, new Remapper(Opcodes.ASM9) {
            private final Map<String, List<String>> resolutionCache = new HashMap<>();

            @Override
            public String mapMethodName(String owner, String name, String descriptor) {
                for (String owned : resolutionOrder(owner)) {
                    String k = key(owned, name, descriptor);
                    if (declaredMethods.contains(k)) {
                        String mapped = renameMethods.get(k);
                        return mapped != null ? mapped : name;
                    }
                }
                return name;
            }

            private List<String> resolutionOrder(String owner) {
                return resolutionCache.computeIfAbsent(owner, this::computeResolutionOrder);
            }

            private List<String> computeResolutionOrder(String owner) {
                LinkedHashSet<String> order = new LinkedHashSet<>();
                order.add(owner);

                String cur = superOf.get(owner);
                while (cur != null && all.containsKey(cur) && order.add(cur)) {
                    cur = superOf.get(cur);
                }

                List<String> queue = new ArrayList<>(order);
                for (int i = 0; i < queue.size(); i++) {
                    List<String> ifs = ifacesOf.get(queue.get(i));
                    if (ifs == null) {
                        continue;
                    }
                    for (String itf : ifs) {
                        if (all.containsKey(itf) && order.add(itf)) {
                            queue.add(itf);
                        }
                    }
                }
                return new ArrayList<>(order);
            }
        });

        ctx.log().debug("methodRenamer renamed " + renameMethods.size()
                + " methods (virtual=" + virtualRenamed
                + ", skippedForLibrary=" + skippedLib + ")");
    }

    private static boolean isEnumFactory(ClassNode owner, MethodNode method) {
        if ((owner.access & Opcodes.ACC_ENUM) == 0) {
            return false;
        }
        return (method.name.equals("values") && method.desc.equals("()[L" + owner.name + ";"))
                || (method.name.equals("valueOf")
                    && method.desc.equals("(Ljava/lang/String;)L" + owner.name + ";"));
    }

    private static boolean eligible(MethodNode mn) {
        if (isSerializationHook(mn) || isAgentEntrypoint(mn)) {
            return false;
        }
        if ("<init>".equals(mn.name) || "<clinit>".equals(mn.name)) {
            return false;
        }
        if ("main".equals(mn.name) && "([Ljava/lang/String;)V".equals(mn.desc)) {
            return false;
        }
        if ((mn.access & Opcodes.ACC_NATIVE) != 0) {
            return false;
        }
        boolean privateOrStatic =
                (mn.access & Opcodes.ACC_PRIVATE) != 0 || (mn.access & Opcodes.ACC_STATIC) != 0;
        return privateOrStatic;
    }

    private static boolean virtualCandidate(MethodNode mn) {
        if (isSerializationHook(mn) || isAgentEntrypoint(mn)) {
            return false;
        }
        if ("<init>".equals(mn.name) || "<clinit>".equals(mn.name)) {
            return false;
        }
        if ("main".equals(mn.name) && "([Ljava/lang/String;)V".equals(mn.desc)) {
            return false;
        }
        if ((mn.access & (Opcodes.ACC_NATIVE | Opcodes.ACC_STATIC | Opcodes.ACC_PRIVATE)) != 0) {
            return false;
        }
        return true;
    }

    // The JVM discovers agent callbacks by name, without a bytecode call site.
    static boolean isAgentEntrypoint(MethodNode mn) {
        return (mn.access & (Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC))
                == (Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC)
                && (mn.name.equals("premain") || mn.name.equals("agentmain"))
                && (mn.desc.equals("(Ljava/lang/String;)V")
                    || mn.desc.equals("(Ljava/lang/String;Ljava/lang/instrument/Instrumentation;)V"));
    }

    // Object streams discover these methods by name, without a bytecode call site to remap.
    static boolean isSerializationHook(MethodNode mn) {
        return switch (mn.name) {
            case "readObject" -> mn.desc.equals("(Ljava/io/ObjectInputStream;)V");
            case "writeObject" -> mn.desc.equals("(Ljava/io/ObjectOutputStream;)V");
            case "readObjectNoData" -> mn.desc.equals("()V");
            case "readResolve", "writeReplace" -> mn.desc.equals("()Ljava/lang/Object;");
            default -> false;
        };
    }

    private static boolean cannotRenameMixinMethod(ClassNode cn, MethodNode mn) {
        if (hasAnnotation(mn.visibleAnnotations, PRESERVED_MIXIN_ANNOTATIONS)
                || hasAnnotation(mn.invisibleAnnotations, PRESERVED_MIXIN_ANNOTATIONS)) {
            return true;
        }
        if (ObfContext.isMixin(cn)) {
            boolean isPrivate = (mn.access & Opcodes.ACC_PRIVATE) != 0;
            boolean isUnique = hasUniqueAnnotation(mn);
            if (!isPrivate && !isUnique) {
                return true;
            }
        }
        return false;
    }

    private static boolean hasUniqueAnnotation(MethodNode mn) {
        String unique = "Lorg/spongepowered/asm/mixin/Unique;";
        return (mn.visibleAnnotations != null && mn.visibleAnnotations.stream().anyMatch(a -> unique.equals(a.desc)))
                || (mn.invisibleAnnotations != null && mn.invisibleAnnotations.stream().anyMatch(a -> unique.equals(a.desc)));
    }

    private static boolean hasAnnotation(List<AnnotationNode> anns, Set<String> targetDescs) {
        if (anns == null) {
            return false;
        }
        for (AnnotationNode an : anns) {
            if (an.desc != null && targetDescs.contains(an.desc)) {
                return true;
            }
        }
        return false;
    }

    /** Methods an external supertype declares; {@code open} when part of the hierarchy is missing. */
    private record Contract(Set<String> methods, boolean open) {

        static final Contract NONE = new Contract(Set.of(), false);

        boolean covers(MethodNode mn) {
            return open || methods.contains(mn.name + mn.desc);
        }

        Contract merge(Contract other) {
            if (other == NONE || other == this) {
                return this;
            }
            if (this == NONE) {
                return other;
            }
            Set<String> union = new HashSet<>(methods);
            union.addAll(other.methods);
            return new Contract(union, open || other.open);
        }
    }

    private static final class Contracts {

        private final ObfContext ctx;
        private final Map<String, Contract> inherited = new HashMap<>();
        private final Map<String, Contract> reachable = new HashMap<>();
        private final Map<String, List<String>> subtypes = new HashMap<>();

        Contracts(ObfContext ctx) {
            this.ctx = ctx;
            for (ClassNode cn : ctx.classes()) {
                if (cn.superName != null) {
                    subtypes.computeIfAbsent(cn.superName, key -> new ArrayList<>()).add(cn.name);
                }
                for (String itf : cn.interfaces) {
                    subtypes.computeIfAbsent(itf, key -> new ArrayList<>()).add(cn.name);
                }
            }
        }

        /** Contracts of the type's own external supertypes. */
        Contract inherited(String type) {
            Contract cached = inherited.get(type);
            if (cached != null) {
                return cached;
            }
            inherited.put(type, Contract.NONE);
            ClassNode node = ctx.getClass(type);
            boolean external = node == null;
            if (external) {
                node = ctx.classPath().header(type);
            }
            if (node == null) {
                Contract unknown = new Contract(Set.of(), true);
                inherited.put(type, unknown);
                return unknown;
            }
            Contract result = Contract.NONE;
            if (external) {
                Set<String> declared = new HashSet<>();
                for (MethodNode mn : node.methods) {
                    declared.add(mn.name + mn.desc);
                }
                result = new Contract(declared, false);
            }
            if (node.superName != null) {
                result = result.merge(inherited(node.superName));
            }
            for (String itf : node.interfaces) {
                result = result.merge(inherited(itf));
            }
            inherited.put(type, result);
            return result;
        }

        /**
         * Also covers every subtype: a class can satisfy an external interface with a method
         * it only inherits, so renaming that method would leave the interface unimplemented.
         */
        Contract reachable(String type) {
            Contract cached = reachable.get(type);
            if (cached != null) {
                return cached;
            }
            reachable.put(type, Contract.NONE);
            Contract result = inherited(type);
            for (String subtype : subtypes.getOrDefault(type, List.of())) {
                result = result.merge(reachable(subtype));
            }
            reachable.put(type, result);
            return result;
        }
    }

    private static String key(String owner, String name, String desc) {
        return owner + SEP + name + SEP + desc;
    }

    private record Decl(ClassNode owner, MethodNode method) {
    }

    private static boolean isRecordAccessor(ClassNode cn, MethodNode mn) {
        if (cn.recordComponents == null || cn.recordComponents.isEmpty()) {
            return false;
        }
        for (var rc : cn.recordComponents) {
            if (mn.name.equals(rc.name) && mn.desc.equals("()" + rc.descriptor)) {
                return true;
            }
        }
        return false;
    }
}