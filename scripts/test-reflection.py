#!/usr/bin/env python3
"""Names that code reaches by string, by contract or by archive layout must survive every preset."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import subprocess
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
JAR = ROOT / 'build/nullfuscator-obf.jar'

MAIN = '''package app;
import java.lang.invoke.*;
import java.lang.reflect.*;
import java.net.*;
import java.util.*;
import java.util.concurrent.Callable;
import java.util.concurrent.atomic.*;
import java.util.function.*;
public class Main {
    static class Counter {
        volatile int hits; volatile long total;
        static final AtomicIntegerFieldUpdater<Counter> HITS =
                AtomicIntegerFieldUpdater.newUpdater(Counter.class, "hits");
        static final VarHandle TOTAL;
        static {
            try { TOTAL = MethodHandles.lookup().findVarHandle(Counter.class, "total", long.class); }
            catch (Exception e) { throw new ExceptionInInitializerError(e); }
        }
    }
    static class Target {
        private String secret = "s3cr3t"; private final Object late = "late";
        public int twice(int x) { return x * 2; }
    }
    static Field field(Class<?> type, String name) throws Exception { return type.getDeclaredField(name); }
    static Field outer(String name) throws Exception { return field(Target.class, name); }
    static Class<?> load(String name) throws Exception { return Class.forName(name); }
    static abstract class Token<T> {
        Type type() { return ((ParameterizedType) getClass().getGenericSuperclass()).getActualTypeArguments()[0]; }
    }
    static void t(String name, Callable<?> body) {
        try { System.out.println(name + "=" + body.call()); }
        catch (Throwable e) {
            while (e.getCause() != null) e = e.getCause();
            System.out.println(name + "!" + e);
        }
    }
    public static void main(String[] args) {
        t("updater", () -> { Counter c = new Counter(); Counter.HITS.incrementAndGet(c);
                             Counter.TOTAL.getAndAdd(c, 5L); return c.hits + c.total; });
        t("forName", () -> ((Supplier<?>) Class.forName("app.Plugin").getDeclaredConstructor().newInstance()).get());
        t("wrapper", () -> ((Supplier<?>) load("app.OtherPlugin").getDeclaredConstructor().newInstance()).get());
        t("method", () -> Target.class.getMethod("twice", int.class).invoke(new Target(), 21));
        t("field", () -> { Field f = Target.class.getDeclaredField("secret"); f.setAccessible(true);
                           return f.get(new Target()); });
        t("nested", () -> { Field f = outer("late"); f.setAccessible(true); return f.get(new Target()); });
        t("handle", () -> MethodHandles.lookup().findVirtual(Target.class, "twice",
                MethodType.methodType(int.class, int.class)).type().parameterCount());
        t("token", () -> new Token<List<String>>() { }.type());
        t("contract", () -> { IntSupplier s = new Inheriting(); return s.getAsInt(); });
        t("relative", () -> new String(Main.class.getResourceAsStream("info.txt").readAllBytes()).trim());
        t("absolute", () -> new String(Main.class.getResourceAsStream("/data/abs.txt").readAllBytes()).trim());
        t("config", () -> { Properties p = new Properties();
                            p.load(Main.class.getResourceAsStream("/data/app.properties"));
                            return ((Supplier<?>) Class.forName(p.getProperty("impl"))
                                    .getDeclaredConstructor().newInstance()).get(); });
        t("isolated", () -> {
            URL self = Main.class.getProtectionDomain().getCodeSource().getLocation();
            Class<?> alone;
            try (URLClassLoader loader = new URLClassLoader(new URL[] { self }, null)) {
                alone = loader.loadClass("app.Alone");
            }
            return alone.getMethod("run", int.class).invoke(null, 20);
        });
    }
}
'''

SOURCES = {
    'app/Main.java': MAIN,
    'app/Plugin.java': 'package app; public class Plugin implements java.util.function.Supplier<String> '
                       '{ public String get() { return "plugin"; } }',
    'app/OtherPlugin.java': 'package app; class OtherPlugin implements java.util.function.Supplier<String> '
                            '{ public String get() { return "other"; } }',
    'app/Configured.java': 'package app; public class Configured implements java.util.function.Supplier<String> '
                           '{ public String get() { return "configured"; } }',
    'app/Provider.java': 'package app; public class Provider { public int getAsInt() { return 31; } }',
    'app/Inheriting.java': 'package app; public class Inheriting extends Provider '
                           'implements java.util.function.IntSupplier { }',
    'app/Alone.java': 'package app; public class Alone { public static int run(int x) { int r = 0; '
                      'for (int i = 0; i < x; i++) { r += i % 3 == 0 ? i : 1; } return r; } }',
    'app/Jni.java': 'package app; public class Jni { native int probe(int x); }',
}


def javac(target, sources, *options):
    root = target.parent / (target.name + '-src')
    for name, text in sources.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding='utf-8')
    subprocess.run(['javac', '-nowarn', '--release', '17', *map(str, options), '-d', str(target),
                    *[str(root / name) for name in sources]], check=True)


def pack(jar, classes, manifest='', prefix='', extra=()):
    with zipfile.ZipFile(jar, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr('META-INF/MANIFEST.MF', 'Manifest-Version: 1.0\r\n' + manifest + '\r\n')
        for path in sorted(classes.rglob('*.class')):
            archive.write(path, prefix + path.relative_to(classes).as_posix())
        for name, data, method in extra:
            archive.writestr(name, data, compress_type=method)


def obfuscate(*args):
    return subprocess.run(['java', '-Xmx512m', '-jar', str(JAR), *map(str, args)],
                          capture_output=True, text=True)


def run(jar):
    return subprocess.run(['java', '-Xverify:all', '-jar', str(jar)], capture_output=True, text=True)


with tempfile.TemporaryDirectory(prefix='nullfuscator-reflection-') as temp:
    work = Path(temp)
    classes = work / 'classes'
    javac(classes, SOURCES)
    original = work / 'input.jar'
    pack(original, classes, 'Main-Class: app.Main\r\n', extra=[
        ('app/info.txt', 'relative', zipfile.ZIP_DEFLATED),
        ('data/abs.txt', 'absolute', zipfile.ZIP_DEFLATED),
        ('data/app.properties', 'impl=app.Configured\n', zipfile.ZIP_DEFLATED)])
    expected = run(original).stdout
    assert '!' not in expected and expected.count('\n') == 13, expected

    def preset(name):
        output = work / (name + '.jar')
        built = obfuscate(original, output, '-p', name, '-s', '42', '-M')
        assert built.returncode == 0, name + ': ' + built.stdout + built.stderr
        actual = run(output)
        assert actual.stdout == expected, name + ':\n' + actual.stdout + actual.stderr
        with zipfile.ZipFile(output) as archive:
            names = archive.namelist()
        assert 'app/Jni.class' in names, name + ': JNI class renamed'
        assert 'app/Plugin.class' not in names, name + ': a class literal should stay renameable'
        return name

    with ThreadPoolExecutor(4) as pool:
        for name in pool.map(preset, ('light', 'balanced', 'strong', 'full')):
            print('PASS reflective names: ' + name)

    # keep.names and per-method exemptions
    kept = work / 'kept.jar'
    config = work / 'keep.hocon'
    config.write_text('classRenamer { enabled:true }\nmethodRenamer { enabled:true }\n'
                      'fieldRenamer { enabled:true, exempt:["field{^app/Provider#}"] }\n'
                      'keep { names: ["class{^app/Provider$}", "method{^app/Alone#run}"] }\n'
                      'stringEncryption { enabled:true, exempt:["method{^app/Plugin#get}"] }\n')
    result = obfuscate(original, kept, '-c', config, '-s', '42', '-M')
    assert result.returncode == 0, result.stderr
    with zipfile.ZipFile(kept) as archive:
        names = archive.namelist()
        assert 'app/Provider.class' in names and 'app/Alone.class' not in names
        bodies = [archive.read(name) for name in names if name.endswith('.class')]
    assert any(b'plugin' in body for body in bodies), 'method exemption ignored'
    assert not any(b'configured' in body for body in bodies), 'exemption leaked to other methods'
    assert run(kept).stdout == expected
    print('PASS keep rules and member exemptions')

    # Misspelled options must not fail silently
    typo = work / 'typo.hocon'
    typo.write_text('clasRenamer { enabled:true }\nnumberEncryption { enabled:true, layrs:2 }\n')
    result = obfuscate(original, work / 'typo.jar', '-c', typo, '-s', '42', '-M')
    output = result.stdout + result.stderr
    assert "'clasRenamer'" in output and "'classRenamer'" in output, output
    assert "'numberEncryption.layrs'" in output and "'layers'" in output, output
    print('PASS unknown configuration is reported')

    # Spring Boot layout: application classes below BOOT-INF, stored nested libraries
    boot_classes = work / 'boot'
    javac(boot_classes, {
        'shop/App.java': 'package shop; public class App { public static void main(String[] a) throws Exception { '
                         'System.out.println(new Greeter().greet() + dep.Lib.value()); } }',
        'shop/Greeter.java': 'package shop; class Greeter extends dep.Lib { String greet() { return "hi"; } }',
        'dep/Lib.java': 'package dep; public class Lib { public static int value() { return 7; } }'})
    launcher = work / 'launcher'
    javac(launcher, {'boot/Launcher.java': '''package boot;
import java.io.*; import java.net.*; import java.nio.file.*; import java.util.jar.*;
public class Launcher { public static void main(String[] a) throws Exception {
    Path dir = Files.createTempDirectory("boot");
    try (JarFile jar = new JarFile(Path.of(Launcher.class.getProtectionDomain().getCodeSource().getLocation().toURI()).toFile())) {
        for (JarEntry e : java.util.Collections.list(jar.entries())) {
            if (!e.getName().startsWith("BOOT-INF/") || e.isDirectory()) continue;
            Path p = dir.resolve(e.getName()); Files.createDirectories(p.getParent());
            try (InputStream in = jar.getInputStream(e)) { Files.copy(in, p); }
        }
        URL[] urls = { dir.resolve("BOOT-INF/classes/").toUri().toURL(), dir.resolve("BOOT-INF/lib/lib.jar").toUri().toURL() };
        new URLClassLoader(urls).loadClass(jar.getManifest().getMainAttributes().getValue("Start-Class"))
                .getMethod("main", String[].class).invoke(null, (Object) new String[0]);
    }
} }'''})
    lib_classes = work / 'lib'
    (lib_classes / 'dep').mkdir(parents=True)
    (boot_classes / 'dep/Lib.class').rename(lib_classes / 'dep/Lib.class')
    nested = work / 'lib.jar'
    pack(nested, lib_classes)
    boot = work / 'boot.jar'
    pack(boot, boot_classes, 'Main-Class: boot.Launcher\r\nStart-Class: shop.App\r\n', 'BOOT-INF/classes/', [
        ('boot/Launcher.class', (launcher / 'boot/Launcher.class').read_bytes(), zipfile.ZIP_DEFLATED),
        ('BOOT-INF/lib/lib.jar', nested.read_bytes(), zipfile.ZIP_STORED)])
    assert run(boot).stdout == 'hi7\n', run(boot).stderr
    boot_config = work / 'boot.hocon'
    boot_config.write_text('classRenamer { enabled:true, renameMain:true }\nmethodRenamer { enabled:true }\n')
    boot_output = work / 'boot-output.jar'
    result = obfuscate(boot, boot_output, '-c', boot_config, '-s', '42', '-M')
    assert result.returncode == 0, result.stderr
    with zipfile.ZipFile(boot_output) as archive:
        names = archive.namelist()
        assert 'boot/Launcher.class' in names and 'BOOT-INF/classes/shop/Greeter.class' not in names, names
        assert all(name.startswith(('BOOT-INF/', 'META-INF/', 'boot/')) for name in names), names
        assert archive.getinfo('BOOT-INF/lib/lib.jar').compress_type == zipfile.ZIP_STORED
    assert run(boot_output).stdout == 'hi7\n', run(boot_output).stderr
    print('PASS Spring Boot layout, Start-Class and stored nested archives')

    # Dependencies: a directory of JARs works, and the tool's own ASM never stands in for one
    asm_app = work / 'asm-app'
    asm_lib = work / 'asm-lib'
    javac(asm_lib, {'org/objectweb/asm/ClassVisitor.java':
                    'package org.objectweb.asm; public class ClassVisitor { public int own() { return 5; } }'})
    javac(asm_app, {'v/Visitor.java': 'package v; public class Visitor extends org.objectweb.asm.ClassVisitor { '
                    'public int own() { return 6; } public static void main(String[] a) { '
                    'org.objectweb.asm.ClassVisitor c = new Visitor(); System.out.println(c.own()); } }'},
          '-cp', asm_lib)
    app = work / 'asm-app.jar'
    pack(app, asm_app, 'Main-Class: v.Visitor\r\nClass-Path: libs/asm.jar\r\n')
    rename = work / 'rename.hocon'
    rename.write_text('classRenamer { enabled:true, renameMain:true }\n'
                      'methodRenamer { enabled:true, renamePublic:true, renameVirtual:true }\n')
    missing = obfuscate(app, work / 'missing.jar', '-c', rename, '-s', '42')
    assert missing.returncode != 0 and 'org/objectweb/asm/ClassVisitor' in missing.stderr, missing.stderr
    libs = work / 'libs'
    libs.mkdir()
    pack(libs / 'asm.jar', asm_lib)
    asm_output = work / 'asm-output.jar'
    result = obfuscate(app, asm_output, '-c', rename, '-l', libs, '-s', '42')
    assert result.returncode == 0, result.stderr
    assert run(asm_output).stdout == '6\n'
    print('PASS library directories and isolation from bundled libraries')

    # A versioned module descriptor alone is not multi-release code
    module = work / 'module.jar'
    module_classes = work / 'module-classes'
    javac(module_classes, {'module-info.java': 'module sample { }', 'm/Main.java':
          'package m; public class Main { public static void main(String[] a) { System.out.println("m"); } }'})
    descriptor = (module_classes / 'module-info.class').read_bytes()
    (module_classes / 'module-info.class').unlink()
    pack(module, module_classes, 'Main-Class: m.Main\r\nMulti-Release: true\r\n',
         extra=[('META-INF/versions/9/module-info.class', descriptor, zipfile.ZIP_DEFLATED)])
    result = obfuscate(module, work / 'module-output.jar', '-p', 'light', '-s', '42', '-M')
    assert result.returncode == 0, result.stderr
    assert run(work / 'module-output.jar').stdout == 'm\n'
    print('PASS versioned module descriptor')
