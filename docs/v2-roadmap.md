# Binwake v2 development

**Goal:** extend native startup compatibility validation without executing image
code, adding a daemon, or implying full runtime readiness.

| Phase | Implemented scope |
| --- | --- |
| 1 — ELF dependencies | Bounded program-header-driven dynamic metadata, transitive dependency resolution and evidence. |
| 2 — Loader behavior | Modern/compat glibc cache, standard default-directory profiles, inherited RPATH/RUNPATH, and musl custom path configuration. |
| 3 — ABI and symbol versions | Native ELF class, byte order and OS/ABI checks; GNU version-definition verification on glibc providers. |
| 4 — Shell delegation | Opt-in, bounded literal unconditional exec grammar; never executes arbitrary scripts. |
| 5 — Policy and graph | Required native platform list, additive process-aware dependency edges, CLI and Action inputs. |
| 6 — Evidence | Regression fixtures, fuzzing, native compiled ELF controls, CLI and Action smoke tests, five pinned public images (six selected architecture results), and local benchmark. |

## Deliberately bounded or unresolved behavior

- Glibc hardware-capability selection, unsupported legacy-only cache formats,
  custom compiled directory profiles, loader command-line overrides, preloading,
  capabilities and secure execution can make a result inconclusive.
- Version-definition checks do not prove individual symbol binding, relocation
  or CPU instruction compatibility; musl version semantics are not assumed.
- Shell statements beyond the literal grammar remain inconclusive.
- No runtime health, mounts, permissions under a particular UID/GID, security,
  trust or publisher attestation guarantee is provided.

Reference implementations for the loader formats and search semantics:
[glibc cache declarations](https://github.com/bminor/glibc/blob/master/sysdeps/generic/dl-cache.h),
[glibc cache lookup](https://github.com/bminor/glibc/blob/master/elf/dl-cache.c),
[glibc search rules](https://github.com/bminor/glibc/blob/master/elf/dl-load.c),
and [musl dynamic linker](https://git.musl-libc.org/cgit/musl/tree/ldso/dynlink.c).

## Release gate

Review the draft branch and the [v2 evidence](v2-validation.md). The existing
`VERSION`, main branch and v1 release remain unchanged until the new behavior
has passed native AMD64 and ARM64 CI and the release has been reviewed. Keep
new checks opt-in while collecting broader real-world adoption evidence.
Unsupported or resource-limited inspection must never become a silent PASS.
