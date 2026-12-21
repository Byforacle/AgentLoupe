# syntax=docker/dockerfile:1

# The digest pins the Ubuntu 26.04 multi-platform image used for the alpha
# release toolchain. Static release builds below explicitly target linux/amd64.
ARG UBUNTU_IMAGE=ubuntu:26.04@sha256:b7f48194d4d8b763a478a621cdc81c27be222ba2206ca3ca6bc42b49685f3d9e

FROM ${UBUNTU_IMAGE} AS build-env

ARG DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        binutils \
        bpftool \
        build-essential \
        ca-certificates \
        clang \
        file \
        libbpf-dev \
        libelf-dev \
        libzstd-dev \
        llvm \
        pkg-config \
        zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /workspace

FROM build-env AS build

COPY Makefile LICENSE NOTICE THIRD_PARTY_NOTICES.md ./
COPY LICENSES/ ./LICENSES/
COPY bpf/ ./bpf/
COPY docs/known_limitations.md ./docs/known_limitations.md
COPY scripts/verify_static.sh ./scripts/verify_static.sh

RUN test "$(dpkg --print-architecture)" = amd64
RUN test -r /sys/kernel/btf/vmlinux || \
    (echo "the Docker host must expose /sys/kernel/btf/vmlinux" >&2; exit 1)
RUN make clean \
    && make agentloupe-collector-static CFLAGS="-O2 -Wall" \
    && strip --strip-unneeded agentloupe-collector-static \
    && ./scripts/verify_static.sh ./agentloupe-collector-static

ARG UBUNTU_IMAGE
ARG VERSION=0.1.0-alpha
ARG SOURCE_DATE_EPOCH=0
ARG VCS_REF=unknown

RUN set -eux; \
    stem="agentloupe-collector-${VERSION#v}-linux-x86_64"; \
    package_dir="/tmp/${stem}"; \
    license_dir="${package_dir}/licenses"; \
    mkdir -p /out "${license_dir}"; \
    cp agentloupe-collector-static "/out/${stem}"; \
    cp agentloupe-collector-static "${package_dir}/agentloupe-collector"; \
    cp LICENSE NOTICE THIRD_PARTY_NOTICES.md docs/known_limitations.md "${package_dir}/"; \
    cp -R LICENSES "${package_dir}/LICENSES"; \
    for package in libc6 libbpf1 libelf1t64 zlib1g libzstd1 gcc-15-base linux-libc-dev; do \
        cp "/usr/share/doc/${package}/copyright" "${license_dir}/${package}.copyright"; \
    done; \
    for license in LGPL-2.1 LGPL-3 GPL-2 GPL-3; do \
        cp "/usr/share/common-licenses/${license}" "${license_dir}/${license}"; \
    done; \
    { \
        echo "version=${VERSION#v}"; \
        echo "target=linux-x86_64"; \
        echo "base_image=${UBUNTU_IMAGE}"; \
        echo "build_kernel=$(uname -r)"; \
        echo "source_date_epoch=${SOURCE_DATE_EPOCH}"; \
        echo "vcs_ref=${VCS_REF}"; \
        sha256sum /sys/kernel/btf/vmlinux; \
        dpkg-query -W -f='${binary:Package}\t${Version}\t${Architecture}\n' \
            binutils bpftool clang-21 gcc-15 libc6-dev libbpf-dev libelf-dev \
            libzstd-dev linux-libc-dev llvm-21 zlib1g-dev; \
    } > "${package_dir}/BUILDINFO"; \
    tar --sort=name \
        --mtime="@${SOURCE_DATE_EPOCH}" \
        --owner=0 --group=0 --numeric-owner \
        -C /tmp -czf "/out/${stem}.tar.gz" "${stem}"; \
    rm -rf "${package_dir}"; \
    cd /out; \
    sha256sum "${stem}" "${stem}.tar.gz" > "${stem}-SHA256SUMS"

FROM scratch AS artifact

COPY --from=build /workspace/agentloupe-collector-static /agentloupe-collector
COPY --from=build /out/ /out/

ENTRYPOINT ["/agentloupe-collector"]
