package com.nullfuscator.obf.core;

import com.typesafe.config.Config;
import com.typesafe.config.ConfigFactory;
import com.typesafe.config.ConfigParseOptions;
import com.typesafe.config.ConfigValueFactory;

import java.io.File;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

public final class ObfConfig {

    private static final Set<String> NAMING_SECTIONS = Set.of(
            "classRenamer", "methodRenamer", "fieldRenamer", "recordMetadata");

    private final Config root;
    private final Set<File> sourceFiles;
    private final Map<String, Section> sections = new ConcurrentHashMap<>();

    private ObfConfig(Config root) {
        this(root, Set.of());
    }

    private ObfConfig(Config root, Set<File> sourceFiles) {
        this.root = root;
        this.sourceFiles = Set.copyOf(sourceFiles);
    }

    public Set<File> sourceFiles() {
        return sourceFiles;
    }

    public static ObfConfig load(File hocon) {
        Set<File> sources = new HashSet<>();
        Config config = loadConfig(hocon.getAbsoluteFile(), new HashSet<>(), sources).resolve();
        return new ObfConfig(config, sources);
    }

    public static ObfConfig loadWithPresetFallback(File configFile, String presetName) {
        ObfConfig custom = load(configFile);
        ObfConfig preset = loadPreset(presetName);
        return new ObfConfig(custom.root.withFallback(preset.root), custom.sourceFiles);
    }

    public static ObfConfig loadPreset(String name) {
        String content = readPresetContent(name);
        Config config = ConfigFactory.parseString(content,
                        ConfigParseOptions.defaults()
                                .setOriginDescription("preset:" + normalizePresetName(name)));
        if (config.hasPath("baseConfig")) {
            config = config.withFallback(loadPreset(config.getString("baseConfig")).root);
        }
        return new ObfConfig(config.resolve(), Set.of());
    }

    public static String normalizePresetName(String name) {
        if (name == null) {
            return null;
        }
        String clean = name.trim().toLowerCase();
        if (clean.endsWith(".hocon")) {
            clean = clean.substring(0, clean.length() - 6);
        }
        return clean;
    }

    public static boolean isKnownPreset(String name) {
        String clean = normalizePresetName(name);
        return "light".equals(clean) || "balanced".equals(clean)
                || "strong".equals(clean) || "full".equals(clean);
    }

    public static String readPresetContent(String name) {
        String clean = normalizePresetName(name);
        if (!isKnownPreset(clean)) {
            throw new IllegalArgumentException("unknown preset: '" + name
                    + "'. Available presets: light, balanced, strong, full");
        }

        String resourcePath = "/presets/" + clean + ".hocon";
        try (java.io.InputStream in = ObfConfig.class.getResourceAsStream(resourcePath)) {
            if (in != null) {
                return new String(in.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
            }
        } catch (java.io.IOException e) {
            throw new RuntimeException("failed to read preset " + clean, e);
        }

        File local = new File("config/" + clean + ".hocon");
        if (local.isFile()) {
            try {
                return java.nio.file.Files.readString(local.toPath(),
                        java.nio.charset.StandardCharsets.UTF_8);
            } catch (java.io.IOException ignored) {
                // Fall through to the exception below.
            }
        }
        throw new IllegalArgumentException("preset resource not found: " + resourcePath);
    }

    public record PresetInfo(String name, String protectionLevel, String sizeImpact,
                             String runtimeOverhead, String description) {
    }

    public static final List<PresetInfo> PRESET_INFOS = List.of(
            new PresetInfo("light", "Basic", "Input-dependent", "Measure",
                    "High-performance services, tick loops, games, Fabric mods"),
            new PresetInfo("balanced", "High", "Input-dependent", "Measure",
                    "Production commercial software, enterprise APIs (Recommended)"),
            new PresetInfo("strong", "Very High", "Input-dependent", "Measure",
                    "Sensitive licensing modules, proprietary algorithms"),
            new PresetInfo("full", "Maximum", "Input-dependent", "Measure",
                    "Maximum paranoia, crack-mes, core cryptographic routines")
    );

    private static Config loadConfig(File file, Set<File> loading, Set<File> sources) {
        if (!loading.add(file)) {
            throw new IllegalArgumentException("configuration inheritance cycle at " + file);
        }
        sources.add(file);

        Config own = ConfigFactory.parseFile(file,
                ConfigParseOptions.defaults().setAllowMissing(false));
        for (var entry : own.entrySet()) {
            String filename = entry.getValue().origin().filename();
            if (filename != null) {
                sources.add(new File(filename));
            }
        }

        if (own.hasPath("baseConfig")) {
            String baseRef = own.getString("baseConfig");
            Config baseConfig;
            if (baseRef.startsWith("preset:")) {
                String presetName = baseRef.substring(7).trim();
                baseConfig = loadPreset(presetName).root;
            } else {
                File base = new File(file.getParentFile(), baseRef).getAbsoluteFile();
                if (!base.exists() && isKnownPreset(baseRef)) {
                    baseConfig = loadPreset(baseRef).root;
                } else {
                    baseConfig = loadConfig(base, loading, sources);
                }
            }
            own = own.withFallback(baseConfig);
        }

        loading.remove(file);
        return own;
    }

    public static ObfConfig empty() {
        return new ObfConfig(ConfigFactory.empty());
    }

    public static ObfConfig parse(String hocon) {
        return new ObfConfig(ConfigFactory.parseString(hocon).resolve());
    }

    public Config raw() {
        return root;
    }

    public ObfConfig withAdditionalLibs(List<String> additional) {
        if (additional.isEmpty()) {
            return this;
        }
        List<String> merged = new java.util.ArrayList<>(libs());
        for (String path : additional) {
            if (!merged.contains(path)) {
                merged.add(path);
            }
        }
        return new ObfConfig(root.withValue("libs", ConfigValueFactory.fromIterable(merged)), sourceFiles);
    }

    public List<String> libs() {
        if (!root.hasPathOrNull("libs")) {
            return Collections.emptyList();
        }
        List<String> result = new ArrayList<>();
        for (String path : safeStringList(root, "libs")) {
            File[] jars = new File(path).listFiles((directory, name) -> name.endsWith(".jar"));
            if (jars == null || jars.length == 0) {
                result.add(path);
                continue;
            }
            // Listing order is platform-dependent and would make builds irreproducible.
            java.util.Arrays.sort(jars);
            for (File jar : jars) {
                result.add(jar.getPath());
            }
        }
        return result;
    }

    public boolean exemptMixins() {
        if (root.hasPath("defaults.partialMixins") && root.getBoolean("defaults.partialMixins")) {
            return false;
        }
        if (root.hasPath("defaults.exemptMixins")) {
            return root.getBoolean("defaults.exemptMixins");
        }
        return true;
    }

    public Section section(String id) {
        return sections.computeIfAbsent(id, key -> {
            boolean present = root.hasPath(key);
            Config section = present ? root.getConfig(key) : ConfigFactory.empty();
            if (present && NAMING_SECTIONS.contains(key) && root.hasPath("defaults.naming")) {
                section = section.withFallback(root.getConfig("defaults.naming"));
            }

            List<String> globalExempt = root.hasPathOrNull("defaults.exempt")
                    ? safeStringList(root, "defaults.exempt")
                    : Collections.emptyList();
            return new Section(section, present, globalExempt);
        });
    }

    private static List<String> safeStringList(Config config, String path) {
        try {
            return config.getStringList(path);
        } catch (RuntimeException e) {
            throw new IllegalArgumentException("configuration '" + path + "' must be a list of strings", e);
        }
    }

    public static final class Section {

        private final Config c;
        private final boolean present;
        private final ExemptMatcher exempt;

        Section(Config c, boolean present, List<String> globalExempt) {
            this.c = c;
            this.present = present;

            LinkedHashSet<String> exemptions = new LinkedHashSet<>(globalExempt);
            if (c.hasPathOrNull("exempt")) {
                exemptions.addAll(safeStringList(c, "exempt"));
            }
            this.exempt = new ExemptMatcher(new ArrayList<>(exemptions));
        }

        public boolean enabled() {
            return getBoolean("enabled", false);
        }

        public boolean present() {
            return present;
        }

        public int getInt(String path, int def) {
            return c.hasPath(path) ? c.getInt(path) : def;
        }

        public boolean getBoolean(String path, boolean def) {
            return c.hasPath(path) ? c.getBoolean(path) : def;
        }

        public String getString(String path, String def) {
            return c.hasPath(path) ? c.getString(path) : def;
        }

        public List<String> getStringList(String path) {
            return c.hasPathOrNull(path) ? safeStringList(c, path) : Collections.emptyList();
        }

        public boolean isExempt(String internalName) {
            return exempt.matches(internalName);
        }

        public ExemptMatcher exempt() {
            return exempt;
        }

        public Config raw() {
            return c;
        }

        private static List<String> safeStringList(Config c, String path) {
            return ObfConfig.safeStringList(c, path);
        }
    }
}
