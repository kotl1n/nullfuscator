package com.nullfuscator.obf.core;

import com.typesafe.config.ConfigObject;
import com.typesafe.config.ConfigValueType;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/** Every recognized section and key. A misspelled option would otherwise silently protect nothing. */
public final class ConfigSchema {

    private static final Map<String, Set<String>> SECTIONS = new TreeMap<>();
    private static final Set<String> SCALARS = Set.of("baseConfig", "libs");
    private static final Set<String> SETTINGS = Set.of(
            "defaults", "budgets", "coverage", "hotPaths", "compatibility", "keep");

    // Names used by the documentation before 0.3.0 that never matched a pass.
    private static final Map<String, String> RENAMED = Map.of(
            "bogusJump", "mangledJump",
            "switchFlow", "flowSwitch",
            "returnFlow", "integerReturn",
            "controlFlow", "safeControlFlow");

    static {
        section("defaults", "exempt", "naming", "exemptMixins", "partialMixins");
        section("budgets", "jarGrowthAllowanceBytes", "maxJarGrowthPercent",
                "classGrowthAllowance", "maxClassGrowthPercent",
                "methodGrowthAllowance", "methodGrowthPerClass", "maxMethodGrowthPercent",
                "instructionGrowthAllowance", "instructionGrowthPerClass", "instructionGrowthPerMethod",
                "maxInstructionGrowthPercent");
        section("coverage", "required", "minPercent");
        section("hotPaths", "exclude");
        section("compatibility", "allowIncompleteClasspath", "allowMultiReleaseRename");
        section("keep", "names", "frameworks");

        section("gsonSchema", "include");
        section("sourceStrip", "stripLineNumbers", "stripLocalVars", "stripSignatures");
        section("annotationSanitizer", "descriptors");
        section("resourceRenamer", "chars", "depth", "excludeNamespaces", "excludeDirectories");
        section("releaseHardening", "stripMavenMetadata", "stripFabricDescription");
        section("semanticCore", "percent", "minOperations", "maxMethods");
        section("semanticFabric", "percent", "minArithmeticOps", "maxMethods", "carriers");
        section("antiDebug", "checkPercent", "detectors", "rejectAgents");
        section("flatten", "percent", "allowReferenceLocals", "bindStringsPercent");
        section("safeControlFlow", "level");
        section("mangledJump");
        section("flowSwitch");
        section("integerReturn");
        section("exceptionReturn", "percent");
        section("antiAI", "level", "decoyMethods", "maxChain", "constantEncodingPercent", "decoyBranchPercent");
        section("numberEncryption", "layers", "opaquePercent");
        section("stringEncryption", "type");
        section("crossClassDispersion", "dispersalPercent", "sinks", "maxPerClass", "variantsPerOpcode",
                "maxHelpers", "maxOperations", "opaqueState");
        section("recordMetadata", "eraseIdentity", "depth", "chars");
        section("fieldPacking", "minFields");
        section("methodRenamer", "depth", "chars", "renameVirtual", "renamePublic");
        section("fieldRenamer", "depth", "chars", "annotatedOnly", "enumConstantsInclude");
        section("methodExtraction", "percent", "maxMethods", "carriers", "minInstructions");
        section("classRenamer", "depth", "chars", "prefix", "renameMain");
        section("methodRelocation", "percent", "maxMethods", "carriers", "minInstructions");
        section("fieldIndirection", "percent");
        section("referenceHiding", "hidePercent", "bootstrapPoolSize", "variantsPerTarget");
        section("antiDecompiler", "level");
        section("antiDeobf", "level", "badSignatures", "badRealClassSignatures", "poisonAnnotations",
                "poisonInnerClasses", "trapRealMethods", "honeypotEvaluators");
        section("fileCrasher");
        section("runtimeIntegrity", "include", "guards", "checkPercent");
    }

    private ConfigSchema() {
    }

    private static void section(String name, String... keys) {
        Set<String> all = new java.util.TreeSet<>(List.of(keys));
        if (!SETTINGS.contains(name)) {
            all.add("enabled");
            all.add("exempt");
        }
        SECTIONS.put(name, all);
    }

    public static Set<String> sections() {
        return SECTIONS.keySet();
    }

    /** One message per section or key that no pass reads. */
    public static List<String> problems(ObfConfig config) {
        List<String> result = new ArrayList<>();
        ConfigObject root = config.raw().root();
        for (String name : new java.util.TreeSet<>(root.keySet())) {
            if (SCALARS.contains(name)) {
                continue;
            }
            Set<String> keys = SECTIONS.get(name);
            if (keys == null) {
                result.add("unknown configuration section '" + name + "' is ignored"
                        + hint(RENAMED.getOrDefault(name, closest(name, SECTIONS.keySet()))));
                continue;
            }
            if (root.get(name).valueType() != ConfigValueType.OBJECT) {
                continue;
            }
            for (String key : new java.util.TreeSet<>(((ConfigObject) root.get(name)).keySet())) {
                if (!keys.contains(key)) {
                    result.add("unknown option '" + name + "." + key + "' is ignored" + hint(closest(key, keys)));
                }
            }
        }
        return result;
    }

    private static String hint(String suggestion) {
        return suggestion == null ? "" : " (did you mean '" + suggestion + "'?)";
    }

    static String closest(String value, Iterable<String> candidates) {
        String best = null;
        int distance = 4;
        for (String candidate : candidates) {
            int current = levenshtein(value, candidate);
            if (current < distance) {
                distance = current;
                best = candidate;
            }
        }
        return best;
    }

    static int levenshtein(String a, String b) {
        int[] costs = new int[b.length() + 1];
        for (int j = 0; j <= b.length(); j++) {
            costs[j] = j;
        }
        for (int i = 1; i <= a.length(); i++) {
            costs[0] = i;
            int diagonal = i - 1;
            for (int j = 1; j <= b.length(); j++) {
                int current = Math.min(1 + Math.min(costs[j], costs[j - 1]),
                        a.charAt(i - 1) == b.charAt(j - 1) ? diagonal : diagonal + 1);
                diagonal = costs[j];
                costs[j] = current;
            }
        }
        return costs[b.length()];
    }
}
