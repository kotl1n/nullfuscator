package com.nullfuscator.obf.core;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.tree.ClassNode;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Reads JDK and dependency class files as data: nothing is defined, linked or initialized.
 * The obfuscator's own bundled libraries are deliberately invisible, so an application that
 * uses a different ASM or Typesafe Config version is analysed against its own copy.
 */
public final class ClassPathIndex implements AutoCloseable {

    private static final Map<String, Module> PLATFORM = platformPackages();

    private final List<String> paths;
    private final Collection<byte[]> nestedArchives;
    private final Map<String, ClassNode> headers = new HashMap<>();
    private URLClassLoader libraries;
    private URLClassLoader nested;
    private Path nestedDirectory;

    public ClassPathIndex(List<String> paths, Collection<byte[]> nestedArchives) {
        this.paths = List.copyOf(paths);
        this.nestedArchives = List.copyOf(nestedArchives);
    }

    private static Map<String, Module> platformPackages() {
        Map<String, Module> packages = new HashMap<>();
        for (Module module : ModuleLayer.boot().modules()) {
            for (String name : module.getPackages()) {
                packages.put(name, module);
            }
        }
        return Map.copyOf(packages);
    }

    /** Opens a class file by internal name, or returns null when nothing on the class path has it. */
    public InputStream open(String internalName) throws IOException {
        String path = internalName + ".class";
        int slash = internalName.lastIndexOf('/');
        Module module = slash < 0 ? null : PLATFORM.get(internalName.substring(0, slash).replace('/', '.'));
        if (module != null) {
            InputStream in = module.getResourceAsStream(path);
            if (in != null) {
                return in;
            }
        }
        if (libraries == null) {
            libraries = loader(paths.stream().map(Path::of).toList());
        }
        InputStream in = libraries.getResourceAsStream(path);
        if (in != null || nestedArchives.isEmpty()) {
            return in;
        }
        return nested().getResourceAsStream(path);
    }

    public boolean contains(String internalName) {
        return header(internalName) != null;
    }

    /** Class declaration without code, or null when the class is absent or unreadable. */
    public ClassNode header(String internalName) {
        if (headers.containsKey(internalName)) {
            return headers.get(internalName);
        }
        ClassNode result = null;
        try (InputStream in = open(internalName)) {
            if (in != null) {
                ClassNode node = new ClassNode();
                new ClassReader(in).accept(node,
                        ClassReader.SKIP_CODE | ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
                result = node;
            }
        } catch (IOException | RuntimeException e) {
            // An unreadable dependency is reported the same way as a missing one.
        }
        headers.put(internalName, result);
        return result;
    }

    private static URLClassLoader loader(List<Path> files) {
        try {
            List<URL> urls = new ArrayList<>();
            for (Path file : files) {
                urls.add(file.toUri().toURL());
            }
            return new URLClassLoader(urls.toArray(URL[]::new), null);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    // Nested archives (Spring Boot, WAR, Fabric jar-in-jar) are only unpacked if something needs them.
    private URLClassLoader nested() throws IOException {
        if (nested == null) {
            nestedDirectory = Files.createTempDirectory("nullfuscator-libs-");
            List<Path> files = new ArrayList<>();
            for (byte[] archive : nestedArchives) {
                files.add(Files.write(nestedDirectory.resolve(files.size() + ".jar"), archive));
            }
            nested = loader(files);
        }
        return nested;
    }

    @Override
    public void close() throws IOException {
        if (libraries != null) {
            libraries.close();
        }
        if (nested != null) {
            nested.close();
        }
        if (nestedDirectory != null) {
            try (var files = Files.list(nestedDirectory)) {
                for (Path file : files.toList()) {
                    Files.deleteIfExists(file);
                }
            }
            Files.deleteIfExists(nestedDirectory);
        }
    }
}
