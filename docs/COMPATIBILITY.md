# Compatibility matrix

The checked cases are compact JVM fixtures. They establish bytecode and resource
contracts, not compatibility with a running Minecraft client or arbitrary
framework reflection graphs.

| Surface | Fixture | Current expected behavior |
| --- | --- | --- |
| Java 17 | records and sealed classes | Obfuscates and runs with `-Xverify:all`. |
| Java 21 | `List.getFirst()` classfile version 65 | Light profile obfuscates and runs on JDK 21. |
| Modules | `module-info` plus executable module | Module metadata remains; class renaming is skipped. |
| Multi-release JAR | `META-INF/versions/17` override | Override remains untouched; class renaming is rejected unless explicitly allowed. |
| Services | `META-INF/services` provider | Descriptor path and provider names remap with classes. |
| Fabric/Mixin/access widener references | resource contract fixture | Referenced class names remain stable. |
| Gson signal | annotated DTO fixture | Field renaming emits a preflight report warning. |
| Reflection by constant name | class, field, method, updater, `VarHandle` and wrapper-method lookups | Works on every preset without rules. |
| Inherited contracts | library interface satisfied by a method of an application superclass | The inherited method keeps its name. |
| Super type tokens | `getGenericSuperclass()` on application types | Signatures are kept even with `stripSignatures`. |
| JNI | class with `native` methods | Class and method names are kept. |
| Separate class loaders | class requested through `ClassLoader.loadClass` | Gains no references to generated classes. |
| Spring Boot / WAR | `BOOT-INF/classes`, `WEB-INF/classes` | Only application classes are processed; layout, `Start-Class` and stored nested JARs are preserved. |
| Spring, JPA, Jackson | Annotated classes and members, Spring Data interfaces, templates, SpEL | Names derived from classes are kept; bodies stay protected. Spring PetClinic (Spring Boot 4.2.0, H2, Thymeleaf) returned identical responses to 34 requests on every preset. Other stacks are untested. |
| Control flow | switches, nested and multi-catch handlers, `finally`, try-with-resources, slot reuse | 24 differential runs (three pass sets, eight seeds) and all four presets. |
| Missing hierarchy | omitted direct superclass | Preflight fails with the missing type list. |

`scripts/test-growth.py` runs on JDK 17, 21 and 25. The Java 21-only fixture is
skipped on JDK 17; Java 17 artifacts execute on each runner's actual JVM.
`.github/workflows/ci.yml` runs all three on Linux, including CLI regressions
and repeat-build comparison. Performance RSS gates require Linux `/proc`.

## Known limits

- `Record.toString()` prints renamed class and component names; enable neither
  `recordMetadata` nor renaming for records whose text form is parsed.
- Names computed at run time cannot be followed. Preflight lists them; pin the
  targets with `keep.names`.

## Not covered

No Minecraft/Fabric game-launch fixture is bundled. A meaningful smoke test
needs a pinned loader, mappings, game assets, mod fixture, headless launch
policy, and a legal way to provision them. Do not equate a verifier-only test
with loading a real mod in the game.

Decompiler and deobfuscator integration is not run because CFR, Vineflower,
JADX, Recaf, and Bytecode Viewer are not vendored in this repository. Their
versions and licenses should be pinned before adding a CI contract.
