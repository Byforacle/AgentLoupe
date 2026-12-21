# Third-Party Notices

AgentLoupe's own code is licensed as described in `NOTICE`. This file lists
third-party software that AgentLoupe distributes or depends on.

## Statically linked collector (release archives only)

The `agentloupe-collector-<version>-linux-x86_64` release binary is linked
statically against the Ubuntu packages recorded in its `BUILDINFO` file. The
archive includes each package's `copyright` file and the referenced license
texts under `licenses/`.

| Component | Ubuntu source package | License |
| --- | --- | --- |
| GNU C Library | `glibc` | LGPL-2.1-or-later, with exceptions documented in its copyright file |
| libbpf | `libbpf` | LGPL-2.1 OR BSD-2-Clause |
| elfutils libelf | `elfutils` | LGPL-3.0-or-later OR GPL-2.0-or-later |
| zlib | `zlib` | Zlib |
| Zstandard | `libzstd` | BSD-3-Clause OR GPL-2.0 |
| GCC runtime and startup files | `gcc-15` | GPL-3.0-or-later with the GCC Runtime Library Exception |
| Linux UAPI headers | `linux` | GPL-2.0 WITH Linux-syscall-note |

Use the exact package versions in `BUILDINFO` to obtain the corresponding
source code. The AgentLoupe sources and the `Dockerfile` that produced the
binary allow it to be rebuilt and relinked against modified libraries.

The dynamically linked development build (`make`) does not embed these
libraries; it uses the ones installed on the build host.

## Python dependencies (installed by pip, not distributed)

| Package | License |
| --- | --- |
| FastAPI | MIT |
| Starlette (FastAPI dependency) | BSD-3-Clause |
| Pydantic | MIT |
| Uvicorn | BSD-3-Clause |
| Brotli | MIT |

## Web UI

The web UI (`web/agentloupe/ui/`) is plain HTML, CSS and JavaScript written
for AgentLoupe. It has no third-party runtime code and loads nothing from the
network.

These notices support attribution and release review. They are not legal
advice: before distributing a static binary, the publisher must confirm that
the source and relinking materials offered meet the LGPL/GPL terms for the
chosen distribution channel.
