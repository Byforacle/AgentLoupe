# Static Collector Build

AgentLoupe publishes the collector as a fully static Linux x86-64 ELF. The BPF
bytecode is compiled first, embedded in the generated libbpf skeleton, and then
linked with static libbpf, libelf, zlib, and zstd archives. The output does not
need those libraries on the target host.

## Build A Release Artifact

Run from the repository root with an x86-64 Linux Docker daemon that exposes
kernel BTF:

```bash
VERSION=v0.1.0-alpha ./scripts/build_static.sh
```

The script builds from a digest-pinned `ubuntu:26.04` base for `linux/amd64`,
records the resolved package versions, and exports:

- `release/agentloupe-collector-0.1.0-alpha-linux-x86_64`: raw collector executable.
- `release/agentloupe-collector-0.1.0-alpha-linux-x86_64.tar.gz`: collector,
  build metadata, project notices and license texts (`LICENSES/`),
  third-party copyright/license files, and known limitations.
- `release/agentloupe-collector-0.1.0-alpha-linux-x86_64-SHA256SUMS`: checksums
  for the raw executable and archive.

`scripts/package_release.sh` includes these artifacts in the complete release
set by default. It builds from the requested committed Git ref, not from
uncommitted working-tree files.

## Use The Build Environment

The dependency layer is a named Docker stage, so it can be reused for local BPF
development:

```bash
docker build --platform linux/amd64 --target build-env -t agentloupe-builder .
docker run --rm \
  -v "$PWD:/workspace" \
  -w /workspace \
  agentloupe-builder \
  make clean agentloupe-collector-static
```

The container reads `/sys/kernel/btf/vmlinux` from Docker's Linux host while
generating `vmlinux.h`. This is a kernel build input, not a userspace package,
so the container deliberately fails with a clear error when BTF is unavailable.
An arm64 Docker daemon is rejected even when it can emulate an amd64 userspace,
because its kernel BTF is not the x86-64 build input used by this release.

`BUILDINFO` records the base image, package versions, build kernel, source date,
Git commit, and SHA-256 of the BTF input. Direct builds from a modified Git
working tree record the commit with a `-dirty` suffix; the full release script
builds from a committed ref. See `THIRD_PARTY_NOTICES.md` before distributing a
static binary; static linking carries source/relinking obligations that do not
apply in the same way to the normal dynamically linked development build.

## Verify And Run

The Docker build runs `scripts/verify_static.sh`, which rejects an ELF with a
program interpreter or any `DT_NEEDED` entries and smoke-tests `--version`.
The same check can be run manually on Linux:

```bash
./scripts/verify_static.sh release/agentloupe-collector-0.1.0-alpha-linux-x86_64
sudo ./release/agentloupe-collector-0.1.0-alpha-linux-x86_64 --target-tree "$PID" \
  --net-prop state > capture.jsonl
```

Static linking removes userspace shared-library requirements; it does not make
eBPF kernel-independent. A target host still needs x86-64 Linux, kernel BTF,
the BPF features used by the collector, sufficient BPF/memlock privileges, and
the TLS binary or libraries selected by the collector arguments.
