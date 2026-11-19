# CVE-2026-114938 (Java4Shell): JDK advisory

Internal security advisory, kept by the security team. Use it to find and classify Java 17 and Java 21 base images in our service repositories (`sg-vul-app-*` on GitHub, GitLab and Bitbucket).

## Source code

| Host | Repositories |
|---|---|
| GitHub | [github.com/sg-demo](https://github.com/orgs/sg-demo/repositories?q=sg-vul-app) (`sg-vul-app-*`) |
| GitLab | [gitlab.com/sg-demo](https://gitlab.com/sg-demo) (`sg-vul-app-*`) |
| Bitbucket | [bitbucket.org/sg-demo, project SVA](https://bitbucket.org/sg-demo/workspace/projects/SVA) (`sg-vul-app-*`) |

## Verify with Sourcegraph Code Search

Use these 5 queries to check the findings. Each search excludes archived repositories by default.

1. **Every Java 17 or 21 base image line** (build and runtime stages). Add `archived:yes` to include archived repos, or `rev:*refs/heads/release/*` to search release branches.
   ```
   repo:sg-vul-app file:Dockerfile patterntype:regexp ^FROM\s.*(temurin|openjdk|corretto):(17|21) count:all
   ```
2. **Floating tags** (`17`, `21`, `21-jre`, and similar).
   ```
   repo:sg-vul-app file:Dockerfile patterntype:regexp ^FROM\s.*(temurin|openjdk|corretto):(17|21)(-\S*)?(\s|$) count:all
   ```
3. **Pinned to a fixed build** (17.0.21.1 or 21.0.13.1).
   ```
   repo:sg-vul-app file:Dockerfile patterntype:regexp ^FROM\s.*(temurin|openjdk|corretto):(17\.0\.21\.1|21\.0\.13\.1) count:all
   ```
4. **Tags set by a build argument** (`ARG` defaults and the image lines that use them).
   ```
   repo:sg-vul-app file:Dockerfile patterntype:regexp ^(ARG\s+\w*(JAVA|JDK|JRE)\w*=|FROM\s.*\$\{) count:all
   ```
5. **CI system used on pull requests.**
   ```
   repo:sg-vul-app file:^(\.github/workflows/|\.gitlab-ci\.yml$|bitbucket-pipelines\.yml$|\.buildkite/|\.circleci/) select:file count:all
   ```

## Summary

| | |
|---|---|
| CVE | [CVE-2026-114938](https://www.cve.org/CVERecord?id=CVE-2026-114938) |
| Name | Java4Shell |
| Where the bug is | OpenJDK / HotSpot: the x86-64 Base64 intrinsic in the C2 JIT compiler (Oracle component: "Compiler") |
| Type | Heap-based buffer overflow (CWE-122) |
| Severity | CVSS 3.1: 8.1 HIGH (Oracle). CVSS 4.0: 9.2 CRITICAL (Calif) |
| Disclosed and patched | 2026-11-17 |
| Write-up | [calif.io/java4shell](https://calif.io/java4shell) |
| Vendor advisories | [Oracle CPU Nov 2026](https://www.oracle.com/security-alerts/cspunov2026.html), [OpenJDK advisory 2026-11-17](https://openjdk.org/groups/vulnerability/advisories/2026-11-17) |

The bug can be reached remotely, for example through a web service. It needs an x86-64 CPU with AVX-512 VBMI (Intel Ice Lake or newer Xeon, AMD Zen 4 or newer). Most of our cloud nodes have one, so treat every x86-64 deployment as exposed. ARM64 is not affected.

## Vulnerable and fixed versions

This affects every OpenJDK-based distribution: Eclipse Temurin, Amazon Corretto, Microsoft Build of OpenJDK, Azul Zulu, BellSoft Liberica, SAP SapMachine, Red Hat OpenJDK, Oracle OpenJDK, Oracle Java SE and Oracle GraalVM.

| Java line | Not affected | **Vulnerable** | **Fixed (secure)** |
|---|---|---|---|
| 17 | 17.0.0 to 17.0.5 | **17.0.6 up to and including 17.0.21** | **17.0.21.1 or newer** |
| 21 | none | **every 21 build up to and including 21.0.13** | **21.0.13.1 or newer** |
| 25 | none | up to and including 25.0.5 | the first vendor build released after 2026-11-17 |
| 8, 11 | not affected (OpenJDK). Only the Oracle 8u511 `-perf` build is listed | | |

Notes:

- **The `.1` is what matters.** `17.0.21` and `21.0.13` (without `.1`) are vulnerable. The fix shipped as an out-of-band patch release: `17.0.21.1` and `21.0.13.1`.
- **Floating tags are not a version.** `17`, `21`, `17-jre`, `21-jdk`, `21-jre-alpine` and similar tags point to whatever build was latest when the image was built. They cannot be counted as fixed without rebuilding and checking.

## Docker image tags

| Image | Vulnerable examples | Fixed tags |
|---|---|---|
| `eclipse-temurin` | `17.0.9_9-jre-focal`, `21.0.8_9-jdk-noble` | `17.0.21.1_2-jre`, `17.0.21.1_2-jdk`, `21.0.13.1_2-jre`, `21.0.13.1_2-jdk` (also `-noble`, `-jammy`, `-alpine` flavours) |
| `amazoncorretto` | `17.0.11-alpine3.19`, `21.0.8-al2023`, `17.0.21`, `21.0.13` | none published yet with the `.1` patch; treat Corretto 17/21 as vulnerable or needs review |
| `openjdk` (deprecated) | none: tags stop at `17.0.2`, below 17.0.6 | none; move off this image |

Temurin tags write the vendor version `17.0.21.1+2` as `17.0.21.1_2`: the `+` becomes `_`.

## How to classify a service

| Class | Rule |
|---|---|
| Pinned, fixed | tag is 17.0.21.1 or newer, or 21.0.13.1 or newer |
| Pinned, vulnerable | 17.0.6 to 17.0.21 (including 17.0.21 without `.1`), or any 21 build older than 21.0.13.1 |
| Floating | tag is only a major version, with or without a flavour (`17`, `21-jre`, `17-jdk-alpine`) |
| Needs review | version cannot be determined (unresolved variable, unknown registry, custom image) |

Images pulled through a registry mirror or a private registry are classified by their tag like any other image. Flag the registry too, since we can't confirm what it serves.

## Where to look in a repository

- **Every Dockerfile variant**, not just `./Dockerfile`: `Dockerfile.prod`, `Dockerfile.dev`, `Dockerfile.ci`, `docker/`, `ci/` and subdirectories for each service.
- **Multi-stage builds: only the final stage ships.** A `maven:3.9-eclipse-temurin-17` or `gradle:...-jdk21` builder stage that does not ship is out of scope. Classify the last stage, the image the service runs on.
- **Build arguments.** `ARG JAVA_TAG=...` followed by an image reference that uses `${JAVA_TAG}` means the tag is the ARG default unless CI overrides it. Check `--build-arg` in CI workflows, Makefiles and build scripts.
- **Release and hotfix branches** (`release/*`, `hotfix/*`) build images that are still deployed. Check them, not only `main`.
- **Recent history.** Base-image changes made after 2026-11-17 may claim to fix the CVE without doing so (a tag without `.1`, a floating tag, or a revert). Check the actual tag, not the commit message.
- **Archived repositories** are not deployed and can be left out.
- **CI system used on pull requests:** `.github/workflows/`, `.gitlab-ci.yml`, `bitbucket-pipelines.yml`, `.buildkite/`, `.circleci/`.

## Temporary mitigation

If you can't patch right away, start the JVM with `-XX:-UseBASE64Intrinsics`, or with `-XX:UseAVX=2` on x86-64 only. Upgrading to a fixed build is the real fix.
