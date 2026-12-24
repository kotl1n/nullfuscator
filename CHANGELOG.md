# Changelog

## Unreleased

- Kept the names that Spring, JPA, Bean Validation, Jackson and templates derive from classes: entities, bean properties, repository query methods, annotated handlers, parameter names, generic signatures, scanned packages and beans named in templates or SpEL. In 0.3.0 every preset produced a Spring Boot application that did not start. Set `keep.frameworks = false` to turn the rules off.
- Preserved directory entries of the input archive; class path scanners need them.
- Gave renamed classes unique simple names, because default bean names are derived from them.
- Reduced the run-time cost of generated code. Kernel time fell by 51-57% for strong and 43-54% for full on two fixtures; see `docs/PERFORMANCE.md`.
  - `antiDeobf` traps read a value drawn once per class instead of the clock, and take the slow detour rarely instead of on half of the calls.
  - `antiDebug` evaluates the JVM arguments once; they cannot change while the JVM runs.
  - `crossClassDispersion` state is drawn once per run and no longer rewritten by every operation, which also removes contention between threads.
  - `antiAI` helpers form chains of at most `maxChain` calls (default 3) instead of one chain through all helpers. Raise it for longer chains at a higher cost.

## 0.3.0

- Rewrote control-flow flattening. It now handles switches, exception handlers, reference locals, reused local slots and values kept on the stack across branches; before, any of these made it skip the method. Coverage at `percent: 100` grew from 118 to 3,519 methods in Guava and from 23 to 1,515 in commons-lang3. State encodings, state updates and dispatcher shapes vary per method, and unused dispatch keys lead to real blocks.
- Added `flatten.bindStringsPercent` and changed `flatten.allowReferenceLocals` to default to true, which is now safe.
- Added `numberEncryption.opaquePercent`: encoded constants, opaque branches and integer returns mix in terms over live locals, so constant folding cannot remove them. Enabled at 20 in strong and 40 in full.
- Guarded methods with exception handlers in `safeControlFlow`, `mangledJump` and `flowSwitch`, which used to skip them.
- Protected dispatch code lightly, so dispersion and antiAI budgets go to application code instead of multiplying the cost of each branch.
- Randomized the fixed markers of integrity guards, poison annotations, cached string constants and junk attributes.
- Reported strings that stay readable in oversized methods.
- Resolved reflective lookups by constant name automatically, including through helper methods: class literals follow the renamed class, members keep their names. Previously strong and full broke `Class.forName`, `getField`, `getMethod`, field updaters and `Lookup.find*`.
- Added `keep.names` with class, method, field and annotation selectors, and made method, field and annotation selectors work in every `exempt` list, where they used to be ignored silently.
- Kept JNI classes, classes named in configuration resources, packages used for relative resources, and generic signatures read by super type tokens.
- Fixed virtual renaming of a method that a subclass uses to satisfy a library interface.
- Supported Spring Boot and WAR layouts, `Start-Class` and stored nested JARs.
- Analysed dependencies without exposing the obfuscator's bundled ASM and Typesafe Config; `--lib` accepts a directory.
- Reported unknown configuration sections and options with a suggestion, and corrected the pass names in the README.
- Scaled the light and balanced growth budgets with input size and raised the balanced base allowance, so small archives no longer abort.
- Accepted archives whose only versioned class is a module descriptor.
- Kept `mangledJump` away from Mixin classes; the exclusion used a name that matched no pass.
- Fixed the launchers in the binary distribution, which did not find the bundled JAR.
- Restored the dispersion helper budget, ran every regression in CI and added JDK 25.

## 0.2.6

- antiAI L1: gave each Feistel helper a distinct round-function flavor (rotate/multiply, multiply-xor-shift, mixed boolean-arithmetic, rotate-xor) so no single inverse template recovers every site. Invertibility is preserved for any round function; the compile-time and emitted forms mirror each other bit-for-bit.
- antiAI L4: added `decoyBranchPercent` — a share of encoded integer sites is wrapped in a runtime-dead branch that assigns a plausibly-wrong value behind a data-dependent opaque-false guard `((s&m)+(s|m))-(s+m)`, which is `0` for every int. The real value always wins; nothing is discarded, so the decoy is not trivially-dead code.
- Kept defaults off the hot path and within existing growth budgets; extended AntiAiRegression to exercise all round-function flavors and to assert decoy branches are emitted. The full 10,800-value differential suite and JVM verification continue to pass.

## 0.2.5

- Reduced cross-class dispersion runtime costs with opaque VarHandle access to private generated state on archives already containing Java 11+ classes. Each helper retains its state reads, updates and arithmetic masking.
- Kept profile percentages, encryption layers, operation/helper budgets and measured protection coverage unchanged. Preserved application volatile-field semantics and invocation-local state sampling for concurrent calls.
- Preserved the previous implementation for archives containing only older class files; added `crossClassDispersion.opaqueState = false` to restore it explicitly.
- Added configurable benchmark warmup and measurement rounds, raw before/after measurements and coverage comparisons. Interleaved fixture medians improved by 24.6% for strong and 50.6% for full, with increased memory usage and archive size documented in `docs/PERFORMANCE.md`.
- Extended regression coverage across all 15 dispersed integer/long operations, overflow, shift boundaries, concurrent calls, live state updates, renamed fields/classes and mixed class-file versions.

## 0.2.4

- Preserved access semantics during class renaming: private members remain private, package-private classes remain together, and packages that reference retained or external classes stay in place.
- Made method extraction and relocation skip bodies that would lose legal access when moved to generated carriers.
- Fixed field packing for constructor initialization and inherited field accesses.
- Made `light` the default profile when neither `--preset` nor `--config` is supplied.
- Made `--dry-run` serialize the archive in memory and enforce output-size budgets without writing artifacts.
- Hardened configuration list validation, stack-trace retracing, negative seed parsing, and `--quiet` output handling.
- Added compatibility coverage for package visibility, private dispatch, nested classes, inherited fields, external dependencies, dry-run budgets, CLI behavior, and retracing.

## 0.2.3-beta

- Refactored the core and transformer implementations for a consistent code style and simpler maintenance.
- Simplified several internal local-variable and initialization paths without changing the public CLI, configuration format, mapping format, or bundled profiles.
- Revalidated the supported transformation matrix: verifier and differential tests, Java 17/21 class files, enum and record handling, Fabric/Mixin and ServiceLoader fixtures, mappings, CLI safety checks, and reproducible packaging.

## 0.2.2-beta

- Reduced archive growth and runtime overhead in strong and full profiles by avoiding repeated protection of generated helpers.
- Reworked exception-return transport to use a shared stackless token and invocation-local results.
- Removed unused field indirection accessors and unused anti-debug detector classes before later transformations expand them.
- Added checksum-checked profile benchmarking with archive and class-size measurements, plus return-transport concurrency regression coverage.
- Added release resource, annotation, Fabric and enum compatibility improvements.

## 0.2.1 — beta

- Added shared configuration defaults for exclusions and naming options.
- Global `defaults.exempt` rules now apply to every transformation, while per-section rules extend them.
- Added regression coverage for configuration defaults, overrides and legacy compatibility.
- Simplified the full protection profile by removing duplicated exclusion and naming settings.

## 0.2.0 — beta

- Added Semantic Core encoded integer-domain protection.
- Added preset-aware CLI improvements and release packaging updates.

## 0.1.0 — beta

First public release candidate. Supports Java 17+ and offline builds.

- Bounded light, balanced and strong profiles; global growth and coverage gates.
- Preflight compatibility warnings, JSON reports, mapping v2 and retrace.
- CLI protects input/configuration/dependency files from sidecar collisions,
  including symbolic and hard links. In-place mappings retain input identity.
- Machine-readable stdout, argument diagnostics, `--help` and `--version`.
- Java 17/21 regression matrix, bytecode verifier and differential cases.
- MIT project license, bundled dependency licenses and verified dependency hashes.
- Reproducible JAR/ZIP packaging with SHA-256 checksums.

### Known limits

This is a beta, not a guarantee of compatibility with arbitrary reflection,
frameworks or Minecraft/Fabric launches. The full profile can materially increase
size and execution cost. The large historical README benchmark has not been
rerun after bounded-growth changes. Full keep rules, shrinking and incremental
caching are not implemented. See `docs/COMPATIBILITY.md` for tested surfaces.
