#!/usr/bin/env python3
"""Names that Spring, JPA and templates derive from classes must survive every preset (offline stubs)."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
JAR = ROOT / 'build/nullfuscator-obf.jar'
RUNTIME = 'import java.lang.annotation.*;\n@Retention(RetentionPolicy.RUNTIME) public @interface '

STUBS = {
    'org/springframework/stereotype/Component': RUNTIME + 'Component { String value() default ""; }',
    'org/springframework/boot/autoconfigure/SpringBootApplication': RUNTIME + 'SpringBootApplication { }',
    'org/springframework/web/bind/annotation/GetMapping': RUNTIME + 'GetMapping { String value(); }',
    'org/springframework/data/repository/Repository': 'public interface Repository<T, I> { }',
    'jakarta/persistence/Entity': RUNTIME + 'Entity { }',
}

APP = {
    'shop/Main': '''package shop;
import java.lang.reflect.*;
import java.nio.file.*;
import java.util.*;
import java.util.jar.*;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.stereotype.Component;
import org.springframework.web.bind.annotation.GetMapping;
@SpringBootApplication public class Main {
    static final String CLASS = ".class";
    public static void main(String[] args) throws Exception {
        String root = Main.class.getPackageName().replace('.', '/') + "/";
        Path self = Path.of(Main.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        TreeSet<String> out = new TreeSet<>();
        Set<String> simple = new HashSet<>();
        try (JarFile jar = new JarFile(self.toFile())) {
            out.add("directory " + (jar.getEntry(root) != null));
            for (JarEntry e : Collections.list(jar.entries())) {
                // Component scanning walks the package of the application class.
                if (!e.getName().startsWith(root) || !e.getName().endsWith(CLASS)) continue;
                Class<?> c = Class.forName(e.getName().substring(0, e.getName().length() - 6).replace('/', '.'),
                        false, Main.class.getClassLoader());
                if (c.isAnnotationPresent(jakarta.persistence.Entity.class)) {
                    out.add("entity " + c.getSimpleName());
                    for (Field f : c.getDeclaredFields())
                        if (!f.isSynthetic() && !Modifier.isStatic(f.getModifiers())) out.add("column " + f.getName());
                    for (Method m : c.getDeclaredMethods())
                        if (m.getName().startsWith("get") && !m.isSynthetic()) out.add("property " + m.getName());
                }
                if (c.isAnnotationPresent(Component.class)) {
                    out.add("unique " + simple.add(c.getSimpleName()));
                    for (Method m : c.getDeclaredMethods()) {
                        GetMapping g = m.getAnnotation(GetMapping.class);
                        if (g != null) out.add("route " + g.value() + " " + m.getParameters()[0].getName());
                    }
                    for (Constructor<?> k : c.getDeclaredConstructors())
                        for (Class<?> p : k.getParameterTypes()) if (p.isInterface()) {
                            out.add("types " + p.getGenericInterfaces()[0].getTypeName());
                            for (Method m : p.getMethods()) out.add("query " + m.getName());
                        }
                    if (c.getSimpleName().equals("PriceFormat")) out.add("bean priceFormat " + c.getMethod("euros", int.class));
                }
            }
        }
        out.add("components " + simple.size());
        out.forEach(System.out::println);
    }
}''',
    'shop/model/Customer': '''package shop.model;
@jakarta.persistence.Entity public class Customer {
    private String lastName = "x";
    public String getLastName() { return lastName; }
    public void setLastName(String value) { lastName = value; }
}''',
    'shop/model/Customers': '''package shop.model;
public interface Customers extends org.springframework.data.repository.Repository<Customer, Integer> {
    Customer findByLastName(String lastName);
}''',
    'shop/web/CustomerPage': '''package shop.web;
import shop.model.*;
@org.springframework.stereotype.Component public class CustomerPage {
    private final Customers customers;
    public CustomerPage(Customers customers) { this.customers = customers; }
    @org.springframework.web.bind.annotation.GetMapping("/find")
    public String find(String lastName) { return customers.findByLastName(lastName).getLastName(); }
}''',
    'shop/web/PriceFormat': '''package shop.web;
@org.springframework.stereotype.Component public class PriceFormat {
    public String euros(int cents) { return cents / 100 + " EUR"; }
}''',
}


def compile_jar(work, name, sources, options=(), resources=None, main=None):
    base = work / name
    for path, text in sources.items():
        file = base / 'src' / (path + '.java')
        file.parent.mkdir(parents=True, exist_ok=True)
        if not text.startswith('package'):
            text = 'package ' + path.rpartition('/')[0].replace('/', '.') + ';\n' + text
        file.write_text(text, encoding='utf-8')
    subprocess.run(['javac', '--release', '17', *options, '-d', str(base / 'out'),
                    *map(str, (base / 'src').rglob('*.java'))], check=True)
    for path, text in (resources or {}).items():
        file = base / 'out' / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(text, encoding='utf-8')
    output = work / (name + '.jar')
    subprocess.run(['jar', '--create', '--file', str(output), *(['--main-class', main] if main else []),
                    '-C', str(base / 'out'), '.'], check=True)
    return output


with tempfile.TemporaryDirectory(prefix='frameworks-') as temp:
    work = Path(temp)
    stubs = compile_jar(work, 'stubs', STUBS)
    app = compile_jar(work, 'app', APP, ('-parameters', '-cp', str(stubs)), main='shop.Main',
                      resources={'templates/list.html': '<p th:text="${@priceFormat.euros(total)}"></p>'})

    def run(jar, main):
        return subprocess.run(['java', '-Xverify:all', '-cp', f'{jar}:{stubs}', main],
                              capture_output=True, text=True)

    expected = run(app, 'shop.Main')
    assert expected.returncode == 0 and 'components 2' in expected.stdout, expected

    def check(case):
        preset, seed = case
        output = work / f'{preset}-{seed}.jar'
        result = subprocess.run(['java', '-Xmx256m', '-jar', str(JAR), str(app), str(output), '-p', preset,
                                 '-s', str(seed), '-l', str(stubs), '-M'], capture_output=True, text=True)
        assert result.returncode == 0, (case, result.stdout[-1500:], result.stderr[-1500:])
        manifest = subprocess.check_output(['unzip', '-p', str(output), 'META-INF/MANIFEST.MF'], text=True)
        main = next(l.split(':', 1)[1].strip() for l in manifest.splitlines() if l.startswith('Main-Class:'))
        actual = run(output, main)
        # The signature prints the declaring class, which only stays in place while templates name it.
        assert actual.stdout == expected.stdout.replace('shop.', main.rpartition('.')[0] + '.') \
            or actual.stdout == expected.stdout, (case, expected.stdout, actual.stdout, actual.stderr[-1500:])

    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(check, [(p, s) for p in ('light', 'balanced', 'strong', 'full') for s in (3, 8)]))
print('PASS frameworks: scanning, bean and entity names, properties, queries, parameters, signatures on every preset')
