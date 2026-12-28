# Binwake v2 development

**Goal:** extend native startup compatibility validation without executing image
code, adding a daemon, or implying full runtime readiness.

## Phase 1 — ELF dependencies (experimental)

- Parse bounded program-header-driven dynamic metadata without section tables.
- Resolve explicit dependency paths and supported search paths in the merged OCI filesystem.
- Traverse transitive dependencies and record requesting object, library name,
  resolved path, architecture, originating layer and checksum.
- Distinguish confirmed incompatibilities from incomplete search or metadata.
- Keep v1 behavior as the default while collecting regression evidence.

## Next phases

1. Implement verified glibc cache parsing and loader-specific search semantics,
   including RUNPATH/RPATH inheritance, musl configuration and hardware-capability paths.
2. Check required/provided ELF symbol versions and architecture-specific ABI constraints.
3. Model bounded, literal shell startup delegation without evaluating script bodies.
4. Add required-platform policy and machine-readable startup graph reporting;
   preserve backwards compatibility or document a schema migration.
5. Validate against synthetic positive/negative controls and real immutable images
   on both native architectures; measure latency, memory and false positives.
6. Promote v2 only after CI, evidence review and documentation are complete.

Runtime behavior remains outside the static compatibility contract. Never convert
an unsupported or resource-limited inspection into a compatibility PASS.
