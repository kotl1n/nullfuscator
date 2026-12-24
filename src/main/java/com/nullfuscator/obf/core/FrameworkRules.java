package com.nullfuscator.obf.core;

import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.AnnotationNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodNode;

import java.beans.Introspector;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Names that dependency injection, persistence, web and serialization frameworks read from classes:
 * bean and entity names, properties, query methods, parameters, and the packages they scan.
 */
final class FrameworkRules {

    private static final List<String> PERSISTENCE = List.of("Ljakarta/persistence/", "Ljavax/persistence/",
            "Lorg/hibernate/annotations/", "Lorg/springframework/data/");
    private static final List<String> BINDING = List.of("Ljakarta/xml/bind/", "Ljavax/xml/bind/",
            "Ljakarta/json/bind/", "Lcom/fasterxml/jackson/", "Ltools/jackson/");
    private static final List<String> INJECTION = List.of("Lorg/springframework/", "Ljakarta/",
            "Ljavax/inject/", "Ljavax/enterprise/", "Ljavax/ws/rs/", "Ljavax/validation/", "Ljavax/transaction/",
            "Ljavax/annotation/PostConstruct;", "Ljavax/annotation/PreDestroy;", "Ljavax/annotation/Resource;",
            "Lio/micronaut/", "Lio/quarkus/", "Lorg/eclipse/microprofile/", "Lorg/apache/ibatis/");

    // Scanning annotations start at the package of the class that carries them.
    private static final Pattern SCANNING = Pattern.compile(
            "Lorg/springframework/.*/(SpringBootApplication|EnableAutoConfiguration|ComponentScan|EntityScan"
                    + "|ConfigurationPropertiesScan|Enable\\w+Repositories);|Lorg/mybatis/.*/MapperScan;");
    private static final Set<String> TEMPLATES = Set.of("html", "xhtml", "htm", "ftl", "ftlh", "mustache", "hbs",
            "jsp", "jspx", "tag", "jte", "vm", "xml", "yml", "yaml", "properties");
    private static final Set<String> PACKAGE_SOURCES = Set.of("properties", "yml", "yaml", "xml");
    private static final Pattern IDENTIFIER = Pattern.compile("[\\p{L}_$][\\p{L}\\p{N}_$]*");
    private static final Pattern CALL = Pattern.compile("([\\p{L}_$][\\p{L}\\p{N}_$]*)\\s*\\(");
    private static final Pattern PACKAGE = Pattern.compile(
            "[\\p{L}_$][\\p{L}\\p{N}_$]*(?:\\.[\\p{L}_$][\\p{L}\\p{N}_$]*)+(\\.\\*)?");

    private final ObfContext ctx;
    private final KeepPolicy policy;
    // Annotations of the application that are themselves annotated with a framework annotation.
    private final Set<String> composed = new HashSet<>();
    private final Set<String> packages = new HashSet<>();
    private final Set<String> methodNames = new HashSet<>();

    private FrameworkRules(ObfContext ctx, KeepPolicy policy) {
        this.ctx = ctx;
        this.policy = policy;
    }

    /** Returns false when the input uses none of the known frameworks. */
    static boolean apply(ObfContext ctx, KeepPolicy policy) {
        FrameworkRules rules = new FrameworkRules(ctx, policy);
        if (!ctx.config().section("keep").getBoolean("frameworks", true) || !rules.detect()) {
            return false;
        }
        rules.collect();
        return true;
    }

    private boolean detect() {
        boolean grown;
        do {
            grown = false;
            for (ClassNode cn : ctx.classes()) {
                if ((cn.access & Opcodes.ACC_ANNOTATION) != 0 && framework(cn.visibleAnnotations)) {
                    grown |= composed.add("L" + cn.name + ";");
                }
            }
        } while (grown);
        for (ClassNode cn : ctx.classes()) {
            if (framework(cn.visibleAnnotations)
                    || cn.fields.stream().anyMatch(fn -> framework(fn.visibleAnnotations))
                    || cn.methods.stream().anyMatch(mn -> framework(mn.visibleAnnotations))) {
                return true;
            }
        }
        for (Map.Entry<String, byte[]> entry : ctx.resources().entrySet()) {
            if (entry.getKey().endsWith(".xml") && text(entry.getValue()).contains("springframework.org/schema/beans")) {
                return true;
            }
        }
        return false;
    }

    private void collect() {
        for (ClassNode cn : ctx.classes()) {
            packages.add(cn.name.substring(0, cn.name.lastIndexOf('/') + 1));
            cn.methods.forEach(mn -> methodNames.add(mn.name));
        }
        Set<String> constants = new HashSet<>();
        for (ClassNode cn : ctx.classes()) {
            keepMembers(cn);
            inspectStrings(cn, constants);
        }
        Set<String> mentioned = new HashSet<>();
        for (Map.Entry<String, byte[]> entry : ctx.resources().entrySet()) {
            inspectResource(entry.getKey(), entry.getValue(), mentioned);
        }
        for (ClassNode cn : ctx.classes()) {
            // The default bean, model attribute or entity name is derived from the simple class name.
            String simple = cn.name.substring(Math.max(cn.name.lastIndexOf('/'), cn.name.lastIndexOf('$')) + 1);
            String implicit = Introspector.decapitalize(simple);
            if (mentioned.contains(implicit)
                    || constants.contains(implicit) && framework(cn.visibleAnnotations)) {
                policy.keepClass(cn.name);
            }
        }
    }

    // ---- members

    private void keepMembers(ClassNode cn) {
        boolean data = matches(cn.visibleAnnotations, PERSISTENCE) || matches(cn.visibleAnnotations, BINDING);
        boolean contract = (cn.access & Opcodes.ACC_INTERFACE) != 0
                && (framework(cn.visibleAnnotations) || queryInterface(cn.name, new HashSet<>())
                || policy.namedInResources(cn.name));
        boolean record = (cn.access & Opcodes.ACC_RECORD) != 0;
        if (data) {
            policy.keepClass(cn.name);
        }
        for (FieldNode fn : cn.fields) {
            boolean instance = (fn.access & Opcodes.ACC_STATIC) == 0;
            if (framework(fn.visibleAnnotations)
                    || instance && (data || record || (fn.access & Opcodes.ACC_PUBLIC) != 0)) {
                policy.keepField(cn.name, fn.name);
            }
        }
        for (MethodNode mn : cn.methods) {
            boolean annotated = framework(mn.visibleAnnotations) || mn.visibleParameterAnnotations != null;
            if (mn.name.equals("<init>") || annotated || contract) {
                policy.keepParameters(cn.name, mn.name, mn.desc);
            }
            if (annotated || contract || accessor(mn) || record && component(cn, mn)) {
                policy.keepMethod(cn.name, mn.name);
            }
        }
    }

    private static boolean accessor(MethodNode mn) {
        if ((mn.access & (Opcodes.ACC_STATIC | Opcodes.ACC_PRIVATE | Opcodes.ACC_SYNTHETIC)) != 0) {
            return false;
        }
        int arguments = Type.getArgumentCount(mn.desc);
        boolean value = !mn.desc.endsWith(")V");
        return arguments == 0 && value && (property(mn.name, "get") || property(mn.name, "is"))
                || arguments == 1 && property(mn.name, "set");
    }

    private static boolean property(String name, String prefix) {
        return name.startsWith(prefix) && name.length() > prefix.length()
                && !Character.isLowerCase(name.charAt(prefix.length()));
    }

    private static boolean component(ClassNode cn, MethodNode mn) {
        return cn.recordComponents != null && cn.recordComponents.stream()
                .anyMatch(rc -> rc.name.equals(mn.name) && mn.desc.equals("()" + rc.descriptor));
    }

    // Spring Data derives queries from the method names of these interfaces.
    private boolean queryInterface(String name, Set<String> seen) {
        if (name == null || !seen.add(name)) {
            return false;
        }
        if (name.startsWith("org/springframework/data/")) {
            return true;
        }
        ClassNode node = ctx.getClass(name);
        return node != null && node.interfaces.stream().anyMatch(itf -> queryInterface(itf, seen));
    }

    // ---- text that refers to names

    private void inspectStrings(ClassNode cn, Set<String> constants) {
        List<AnnotationNode> annotations = new ArrayList<>();
        addAll(annotations, cn.visibleAnnotations);
        cn.fields.forEach(fn -> addAll(annotations, fn.visibleAnnotations));
        for (MethodNode mn : cn.methods) {
            addAll(annotations, mn.visibleAnnotations);
            if (mn.visibleParameterAnnotations != null) {
                for (List<AnnotationNode> parameter : mn.visibleParameterAnnotations) {
                    addAll(annotations, parameter);
                }
            }
            for (AbstractInsnNode insn : mn.instructions) {
                if (insn instanceof LdcInsnNode ldc && ldc.cst instanceof String value) {
                    constants.add(value);
                    Matcher name = PACKAGE.matcher(value);
                    if (name.matches()) {
                        keepPackage(name);
                    }
                }
            }
        }
        for (AnnotationNode annotation : annotations) {
            if (!framework(annotation.desc)) {
                continue;
            }
            if (SCANNING.matcher(annotation.desc).matches()) {
                policy.keepHierarchy(cn.name.substring(0, cn.name.lastIndexOf('/') + 1));
            }
            for (String value : strings(annotation.values, new ArrayList<>())) {
                Matcher identifier = IDENTIFIER.matcher(value);
                if (identifier.matches() && methodNames.contains(value)) {
                    policy.keepMethod(value);
                }
                identifier.reset();
                while (identifier.find()) {
                    constants.add(identifier.group());
                }
                keepCalls(value);
                Matcher name = PACKAGE.matcher(value);
                while (name.find()) {
                    keepPackage(name);
                }
            }
        }
        // Composed scanning annotations count as well.
        if (cn.visibleAnnotations != null && cn.visibleAnnotations.stream().anyMatch(a -> scans(a.desc, new HashSet<>()))) {
            policy.keepHierarchy(cn.name.substring(0, cn.name.lastIndexOf('/') + 1));
        }
    }

    private boolean scans(String descriptor, Set<String> seen) {
        if (SCANNING.matcher(descriptor).matches()) {
            return true;
        }
        if (!composed.contains(descriptor) || !seen.add(descriptor)) {
            return false;
        }
        ClassNode node = ctx.getClass(descriptor.substring(1, descriptor.length() - 1));
        return node.visibleAnnotations.stream().anyMatch(a -> scans(a.desc, seen));
    }

    private void inspectResource(String path, byte[] data, Set<String> mentioned) {
        String leaf = path.substring(path.lastIndexOf('/') + 1).toLowerCase(Locale.ROOT);
        String extension = leaf.substring(leaf.lastIndexOf('.') + 1);
        if (!TEMPLATES.contains(extension) || path.startsWith("META-INF/")
                || leaf.equals("git.properties") || leaf.equals("build-info.properties")) {
            return;
        }
        String text = text(data);
        Matcher identifier = IDENTIFIER.matcher(text);
        while (identifier.find()) {
            mentioned.add(identifier.group());
        }
        keepCalls(text);
        if (PACKAGE_SOURCES.contains(extension)) {
            // Logger levels are keys, so the package follows a fixed prefix.
            Matcher name = PACKAGE.matcher(text.replace("logging.level.", " "));
            while (name.find()) {
                keepPackage(name);
            }
        }
    }

    private void keepCalls(String text) {
        Matcher call = CALL.matcher(text);
        while (call.find()) {
            if (methodNames.contains(call.group(1))) {
                policy.keepMethod(call.group(1));
            }
        }
    }

    private void keepPackage(Matcher name) {
        String value = name.group();
        boolean pattern = name.group(1) != null;
        String prefix = (pattern ? value.substring(0, value.length() - 2) : value).replace('.', '/') + "/";
        List<String> covered = packages.stream().filter(candidate -> candidate.startsWith(prefix)).toList();
        if (covered.isEmpty()) {
            return;
        }
        policy.keepPackage(prefix);
        policy.keepHierarchy(prefix);
        if (pattern) {
            covered.forEach(policy::keepPackage);
        }
    }

    // ---- annotations

    private boolean framework(List<AnnotationNode> annotations) {
        return annotations != null && annotations.stream().anyMatch(a -> framework(a.desc));
    }

    private boolean framework(String descriptor) {
        return composed.contains(descriptor) || startsWithAny(descriptor, INJECTION)
                || startsWithAny(descriptor, PERSISTENCE) || startsWithAny(descriptor, BINDING);
    }

    private static boolean matches(List<AnnotationNode> annotations, List<String> prefixes) {
        return annotations != null && annotations.stream()
                .anyMatch(a -> startsWithAny(a.desc, prefixes) && !SCANNING.matcher(a.desc).matches());
    }

    private static boolean startsWithAny(String value, List<String> prefixes) {
        return prefixes.stream().anyMatch(value::startsWith);
    }

    private static void addAll(List<AnnotationNode> target, List<AnnotationNode> source) {
        if (source != null) {
            target.addAll(source);
        }
    }

    private static List<String> strings(Object value, List<String> result) {
        if (value instanceof String text) {
            result.add(text);
        } else if (value instanceof AnnotationNode nested) {
            strings(nested.values, result);
        } else if (value instanceof List<?> list) {
            list.forEach(item -> strings(item, result));
        }
        return result;
    }

    private static String text(byte[] data) {
        return new String(data, StandardCharsets.UTF_8);
    }
}
