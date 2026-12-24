package com.nullfuscator.obf.core;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.tree.ClassNode;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.Comparator;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Locale;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.JarOutputStream;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;

public final class JarIO {

    private JarIO() {}

    public static void read(File input, ObfContext ctx) throws IOException {
        ctx.inputJarBytes(input.length());
        try (JarFile jar = new JarFile(input)) {
            // ZIP insertion order must not affect random draws in the pipeline.
            var entries = jar.stream().sorted(Comparator.comparing(JarEntry::getName)).toList();
            String prefix = applicationPrefix(entries);
            ctx.entryPrefix(prefix);
            for (JarEntry e : entries) {
                if (e.isDirectory()) {
                    ctx.directoryEntries(true);
                    continue;
                }
                byte[] data = readAll(jar.getInputStream(e));
                String name = e.getName();
                // Spring Boot and Fabric loaders map stored nested archives directly.
                if (e.getMethod() == ZipEntry.STORED && name.endsWith(".jar")) {
                    ctx.storedResources().add(name);
                }

                if (name.startsWith(prefix) && name.endsWith(".class") && !name.startsWith("META-INF/")) {
                    try {
                        ClassReader cr = new ClassReader(data);
                        ClassNode cn = new ClassNode();
                        cr.accept(cn, ClassReader.EXPAND_FRAMES);
                        if (name.equals(prefix + cn.name + ".class")) {
                            ctx.putClass(cn);
                        } else {
                            ctx.resources().put(name, data);
                            ctx.log().warn("kept class stored outside its package path: " + name);
                        }
                    } catch (RuntimeException ex) {

                        ctx.resources().put(name, data);
                        ctx.log().warn("kept unparseable class as resource: " + name);
                    }
                } else {
                    ctx.resources().put(name, data);
                }
            }
        }
    }

    // Launcher classes outside this directory cannot see application classes, so they stay untouched.
    private static String applicationPrefix(java.util.List<JarEntry> entries) {
        for (String prefix : new String[] { "BOOT-INF/classes/", "WEB-INF/classes/" }) {
            for (JarEntry entry : entries) {
                if (entry.getName().startsWith(prefix)) {
                    return prefix;
                }
            }
        }
        return "";
    }

    public static void write(File output, ObfContext ctx) throws IOException {
        Path target = output.toPath().toAbsolutePath();
        Path parent = target.getParent();
        if (parent == null) parent = Path.of(".").toAbsolutePath();
        Files.createDirectories(parent);
        Path staged = Files.createTempFile(parent, ".nullfuscator-obf-", ".jar.tmp");
        boolean installed = false;
        try {
            writeArchive(staged, ctx);
            BudgetPolicy.verifyJar(ctx, Files.size(staged));
            try {
                Files.move(staged, target, StandardCopyOption.ATOMIC_MOVE,
                        StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(staged, target, StandardCopyOption.REPLACE_EXISTING);
            }
            installed = true;
        } finally {
            if (!installed) Files.deleteIfExists(staged);
        }
    }

    private static void writeArchive(Path output, ObfContext ctx) throws IOException {
        try (OutputStream out = Files.newOutputStream(output)) {
            writeArchive(out, ctx);
        }
    }

    public static void verify(ObfContext ctx) throws IOException {
        CountingOutputStream out = new CountingOutputStream();
        writeArchive(out, ctx);
        BudgetPolicy.verifyJar(ctx, out.count);
    }

    private static final class CountingOutputStream extends OutputStream {
        private long count;

        @Override
        public void write(int value) {
            count++;
        }

        @Override
        public void write(byte[] bytes, int offset, int length) {
            count += length;
        }
    }

    private static void writeArchive(OutputStream output, ObfContext ctx) throws IOException {
        String prefix = ctx.entryPrefix();
        try (JarOutputStream out = new JarOutputStream(output)) {
            out.setLevel(java.util.zip.Deflater.BEST_COMPRESSION);
            var hierarchy = new HierarchyClassWriter.Hierarchy(ctx.classMap(), ctx.classPath());
            // JarInputStream only recognizes a manifest at the start of the archive.
            byte[] manifest = ctx.resources().get("META-INF/MANIFEST.MF");
            if (manifest != null) {
                out.putNextEntry(stableEntry("META-INF/MANIFEST.MF"));
                out.write(manifest);
                out.closeEntry();
            }
            var classes = ctx.snapshot();
            classes.sort(Comparator.comparing(cn -> cn.name));
            if (ctx.directoryEntries()) {
                writeDirectories(out, ctx, classes);
            }
            var protectedBytes = new java.util.TreeMap<String, byte[]>();
            for (ClassNode cn : classes) {
                byte[] bytes;
                try {
                    ClassWriter cw = new HierarchyClassWriter(
                            ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS, hierarchy);
                    cn.accept(cw);
                    bytes = cw.toByteArray();
                } catch (RuntimeException | LinkageError ex) {

                    throw new IOException("failed to compute stack-map frames for "
                            + cn.name, ex);
                }
                if (ctx.integrityPlan() != null && ctx.integrityPlan().classes().contains(cn.name)) {
                    protectedBytes.put(cn.name, bytes);
                } else {
                    out.putNextEntry(stableEntry(prefix + cn.name + ".class"));
                    out.write(bytes);
                    out.closeEntry();
                }
            }
            if (ctx.integrityPlan() != null) {
                var plan = ctx.integrityPlan();
                if (ctx.resources().containsKey(plan.resource())) throw new IOException("Integrity resource collision");
                byte[] index = plan.seal(protectedBytes);
                for (var entry : protectedBytes.entrySet()) {
                    out.putNextEntry(stableEntry(prefix + entry.getKey() + ".class"));
                    out.write(entry.getValue());
                    out.closeEntry();
                }
                out.putNextEntry(stableEntry(plan.resource()));
                out.write(index);
                out.closeEntry();
            }
            int removedSignatures = 0;
            for (var entry : new java.util.TreeMap<>(ctx.resources()).entrySet()) {
                if (entry.getKey().equals("META-INF/MANIFEST.MF")) continue;
                if (isSignatureArtifact(entry.getKey())) {
                    removedSignatures++;
                    continue;
                }
                ZipEntry item = stableEntry(entry.getKey());
                if (ctx.storedResources().contains(entry.getKey())) {
                    store(item, entry.getValue());
                }
                out.putNextEntry(item);
                out.write(entry.getValue());
                out.closeEntry();
            }
            if (removedSignatures > 0) {
                ctx.log().warn("removed " + removedSignatures
                        + " invalidated JAR signature artifacts; sign the output JAR again");
            }
        }
    }

    private static boolean isSignatureArtifact(String name) {
        if (name == null) return false;
        String upper = name.replace('\\', '/').toUpperCase(Locale.ROOT);
        if (!upper.startsWith("META-INF/")) return false;
        String leaf = upper.substring("META-INF/".length());
        if (leaf.indexOf('/') >= 0) return false;
        return leaf.endsWith(".SF") || leaf.endsWith(".RSA")
                || leaf.endsWith(".DSA") || leaf.endsWith(".EC")
                || leaf.startsWith("SIG-");
    }

    private static ZipEntry stableEntry(String name) {
        ZipEntry entry = new ZipEntry(name);
        entry.setTime(0L);
        return entry;
    }

    private static void writeDirectories(JarOutputStream out, ObfContext ctx, java.util.List<ClassNode> classes)
            throws IOException {
        var paths = new java.util.HashSet<>(ctx.resources().keySet());
        classes.forEach(cn -> paths.add(ctx.entryPrefix() + cn.name));
        var directories = new java.util.TreeSet<String>();
        for (String path : paths) {
            for (int end = path.lastIndexOf('/'); end > 0; end = path.lastIndexOf('/', end - 1)) {
                directories.add(path.substring(0, end + 1));
            }
        }
        for (String directory : directories) {
            ZipEntry entry = stableEntry(directory);
            store(entry, new byte[0]);
            out.putNextEntry(entry);
            out.closeEntry();
        }
    }

    private static void store(ZipEntry entry, byte[] data) {
        CRC32 checksum = new CRC32();
        checksum.update(data);
        entry.setMethod(ZipEntry.STORED);
        entry.setSize(data.length);
        entry.setCompressedSize(data.length);
        entry.setCrc(checksum.getValue());
    }

    private static byte[] readAll(InputStream in) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream(Math.max(64, in.available()));
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) != -1) bos.write(buf, 0, n);
        in.close();
        return bos.toByteArray();
    }
}
