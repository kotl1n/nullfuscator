#!/usr/bin/env python3
"""Differential test for flattening, opaque predicates and number encryption."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import subprocess
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
JAR = ROOT / 'build/nullfuscator-obf.jar'

SOURCE = r'''package cf;
import java.util.*;
import java.util.function.*;
public class Main {
    interface Shape { double area(); }
    record Circle(double r) implements Shape { public double area() { return 3 * r * r; } }
    record Square(double s) implements Shape { public double area() { return s * s; } }
    static class Resource implements AutoCloseable {
        final StringBuilder log; final boolean failing;
        Resource(StringBuilder log, boolean failing) { this.log = log; this.failing = failing; }
        public void close() { log.append("c"); if (failing) throw new IllegalStateException("close"); }
    }
    static int tableSwitch(int x) {
        int r = 0;
        for (int i = 0; i < 4; i++) switch ((x + i) % 5) { case 0: r += 1; case 1: r += 10; break;
            case 2: r *= 3; break; case 3: continue; default: r -= 7; }
        return r;
    }
    static int lookupSwitch(int x) { switch (x) { case -9000: return 1; case 7: return 2; case 123456: return 3; default: return x > 0 ? 4 : 5; } }
    static String stringSwitch(String s) {
        switch (s) { case "Aa": return "first"; case "BB": return "second"; case "": return "empty"; default: return s + "?"; }
    }
    static String nested(int x) {
        StringBuilder log = new StringBuilder();
        for (int i = 0; i < 3; i++) {
            try {
                log.append(i);
                try { if (x == i) throw new IllegalArgumentException("a" + i); if (x == i + 10) throw new RuntimeException("r"); log.append(100 / (x - i)); }
                catch (IllegalArgumentException e) { log.append(e.getMessage()); if (i == 1) continue; }
                finally { log.append("f"); }
                log.append(";");
            } catch (ArithmeticException | IllegalStateException e) { log.append("math"); break; }
            catch (RuntimeException e) { log.append(e.getMessage()); }
        }
        return log.toString();
    }
    static String resources(int x) {
        StringBuilder log = new StringBuilder();
        try (Resource a = new Resource(log, x == 1); Resource b = new Resource(log, x > 1)) {
            log.append("b"); if (x == 3) throw new Exception("body");
        } catch (Exception e) { log.append(e.getMessage()).append(e.getSuppressed().length); }
        return log.toString();
    }
    static int finallyReturn(int x) { try { if (x > 2) return x / (x - 3); x += 5; } catch (ArithmeticException e) { return -1; } finally { x++; if (x == 6) return 66; } return x; }
    static String slotReuse(int n) {
        String out = "";
        for (int i = 0; i < n; i++) {
            if (i % 2 == 0) { String s = "s" + i; Object[] a = { s, i }; out += s.length() + a.length; }
            else { List<Integer> l = new ArrayList<>(); l.add(i); long w = l.get(0) * 3L; double d = w / 2.0; out += l.size() + ":" + w + d; }
            { int[] q = { i, i + 1 }; for (int v : q) out += v; } { float f = i / 4f; if (f > 0.2f) out += f; }
        }
        return out;
    }
    static Object mixed(int x) { Object v = null; if (x == 0) v = "text"; else if (x == 1) v = 42; else if (x == 2) v = new int[] { 1, 2 };
        if (v instanceof String) { String s = (String) v; return s.length(); } if (v instanceof int[]) { int[] a = (int[]) v; return a[1]; } return v; }
    static CharSequence reassigned(Object o, int n) { for (int i = 0; i < n; i++) { if (o instanceof String) o = ((String) o) + i; else o = String.valueOf(o); } CharSequence c = (CharSequence) o; return c.subSequence(0, Math.min(4, c.length())); }
    static int ternaries(int a, int b) { return Math.max(a > b ? a - b : (b > 3 ? b : -a), a == 0 || b != 0 && a < b ? 9 : new StringBuilder(a > 1 ? "xx" : "y").length()); }
    static double shapes(int n) { Shape s = null; double t = 0; for (int i = 1; i <= n; i++) { if (i % 3 == 0) s = new Square(i); else s = new Circle(i); t += s.area(); } return s == null ? -1 : t; }
    static long longs(long a, int n) { long x = a, y = 1; while (n-- > 0) { if ((x & 1) == 0) x = x / 2 + y; else { x = 3 * x + 1; y ^= x << 3; } if (y > 1L << 60) y >>>= 7; } return x ^ y; }
    static int labeled(int n) { int c = 0; outer: for (int i = 0; i < n; i++) { for (int j = 0; j < n; j++) { if (j == i) continue outer; if (i * j > 12) break outer; c += i ^ j; } } return c; }
    static int recursion(int n) { if (n < 2) return n; int a = recursion(n - 1); int b = recursion(n - 2); return a > 1000 ? a - b : a + b; }
    static synchronized int locked(int x) { if (x > 1) { for (int i = 0; i < x; i++) x ^= i; return x; } return -x; }
    static int monitor(int x) { Object lock = new Object(); synchronized (lock) { if (x > 2) return x; x *= 5; } return x; }
    static String lambdas(int n) { IntFunction<String> f = i -> { if (i < 0) return "neg"; int k = i; while (k > 9) k /= 10; return "" + k; }; String r = ""; for (int i = -1; i < n; i += 13) r += f.apply(i); return r; }
    static int consts(int x) { boolean b = false; byte y = -3; char c = 'q'; short s = 3000; if (x > 5) { b = true; y = 7; c++; s = -1; } return (b ? 1 : 0) + y * c + s; }
    static boolean flags(boolean a, boolean b, int[] seen) { return a && seen[0]++ < 5 || !b && seen[0]++ > 2; }
    int field; Main self(int n) { Main m = this; while (n-- > 0) { if (n == 3) m = new Main(); m.field += n; } return m; }
    static void p(Object... v) { System.out.println(Arrays.deepToString(v)); }
    public static void main(String[] args) {
        for (int i = -3; i < 16; i++) p(tableSwitch(i + 3), lookupSwitch(i), nested(i), resources(i), finallyReturn(i), slotReuse(i), ternaries(i, 5 - i), shapes(i), longs(i * 977L, 40), labeled(i), locked(i), monitor(i), consts(i));
        p(lookupSwitch(-9000), lookupSwitch(123456)); for (String s : new String[] { "Aa", "BB", "", "C#" }) p(stringSwitch(s));
        for (int i = 0; i < 4; i++) p(mixed(i), reassigned(i, i + 1), reassigned("ab", i)); int[] seen = { 0 };
        for (int i = 0; i < 9; i++) p(flags(i % 2 == 0, i % 3 == 0, seen), seen[0]); p(recursion(20), lambdas(200), new Main().self(6).field);
        try { slotReuse(1).substring(99); } catch (StringIndexOutOfBoundsException e) { p("bounds"); }
    }
}
'''

PROFILES = {
    'flatten': 'flatten { enabled:true, percent:100, bindStringsPercent:50 }\nstringEncryption { enabled:true, type:POLYMORPHIC }\n',
    'guards': 'safeControlFlow { enabled:true, level:3 }\nmangledJump { enabled:true }\nflowSwitch { enabled:true }\n'
              'integerReturn { enabled:true }\nnumberEncryption { enabled:true, layers:3, opaquePercent:100 }\n',
    'combined': 'flatten { enabled:true }\nsafeControlFlow { enabled:true, level:2 }\nmangledJump { enabled:true }\n'
                'flowSwitch { enabled:true }\nintegerReturn { enabled:true }\nstringEncryption { enabled:true, type:POLYMORPHIC }\n'
                'numberEncryption { enabled:true, layers:2, opaquePercent:60 }\nclassRenamer { enabled:true, renameMain:true }\n',
}

with tempfile.TemporaryDirectory(prefix='nullfuscator-controlflow-') as temp:
    work = Path(temp)
    source = work / 'src/cf/Main.java'
    source.parent.mkdir(parents=True)
    source.write_text(SOURCE, encoding='utf-8')
    inputs = {}
    # -g keeps local variable and line tables, which flattening has to keep valid.
    for kind, options in {'debug': ['-g'], 'plain': ['-g:none']}.items():
        classes = work / kind
        subprocess.run(['javac', '-nowarn', '--release', '17', *options, '-d', str(classes), str(source)], check=True)
        inputs[kind] = work / (kind + '.jar')
        with zipfile.ZipFile(inputs[kind], 'w') as archive:
            archive.writestr('META-INF/MANIFEST.MF', 'Manifest-Version: 1.0\r\nMain-Class: cf.Main\r\n\r\n')
            for path in sorted(classes.rglob('*.class')):
                archive.write(path, path.relative_to(classes).as_posix())
    expected = subprocess.run(['java', '-jar', str(inputs['debug'])], capture_output=True, text=True, check=True).stdout
    assert expected.count('\n') > 30

    def check(case):
        profile, seed = case
        config = work / f'{profile}.hocon'
        output = work / f'{profile}-{seed}.jar'
        original = inputs['debug' if seed % 2 else 'plain']
        built = subprocess.run(['java', '-Xmx512m', '-jar', str(JAR), str(original), str(output), '-c', str(config),
                                '-s', str(seed), '-M', '-v'], capture_output=True, text=True)
        assert built.returncode == 0, f'{case}: {built.stderr}'
        actual = subprocess.run(['java', '-Xverify:all', '-jar', str(output)], capture_output=True, text=True)
        assert actual.stdout == expected, f'{case}: {actual.stderr[:2000]}\n{actual.stdout[:2000]}'
        flattened = re.search(r'flatten: (\d+) methods flattened', built.stderr + built.stdout)
        if flattened:
            assert int(flattened.group(1)) >= 20, f'{case}: only {flattened.group(1)} methods flattened'
        return profile

    for profile, text in PROFILES.items():
        (work / f'{profile}.hocon').write_text(text)
    cases = [(profile, seed) for profile in PROFILES for seed in range(1, 9)]
    with ThreadPoolExecutor(4) as pool:
        done = list(pool.map(check, cases))
    for profile in PROFILES:
        print(f'PASS control flow {profile}: {done.count(profile)} seeds')

    # Presets must stay inside their own budgets on a small archive, not only on large ones.
    def preset(name):
        output = work / f'preset-{name}.jar'
        built = subprocess.run(['java', '-Xmx512m', '-jar', str(JAR), str(inputs['debug']), str(output), '-p', name,
                                '-s', '11', '-M'], capture_output=True, text=True)
        assert built.returncode == 0, f'{name}: {built.stderr}'
        actual = subprocess.run(['java', '-Xverify:all', '-jar', str(output)], capture_output=True, text=True)
        assert actual.stdout == expected, f'{name}: {actual.stderr[:2000]}'
        return name

    with ThreadPoolExecutor(4) as pool:
        print('PASS control flow presets: ' + ', '.join(pool.map(preset, ('light', 'balanced', 'strong', 'full'))))

    # Same seed, same bytes: the passes may not depend on identity or iteration order.
    twice = [work / 'again-1.jar', work / 'again-2.jar']
    for output in twice:
        subprocess.run(['java', '-jar', str(JAR), str(inputs['debug']), str(output), '-c',
                        str(work / 'combined.hocon'), '-s', '5', '-M', '-q'], check=True, capture_output=True)
    assert twice[0].read_bytes() == twice[1].read_bytes()
    print('PASS control flow output is reproducible')
