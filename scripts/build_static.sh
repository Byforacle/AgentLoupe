#!/usr/bin/env bash
# Build and export the x86-64 static collector with the Docker build environment.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${1:-${ROOT}/release}"
VERSION="${VERSION:-v0.1.0-alpha}"
RELEASE_VERSION="${VERSION#v}"
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-0}"
VCS_REF="${VCS_REF:-}"
DOCKER="${DOCKER:-docker}"

if [[ ! "${RELEASE_VERSION}" =~ ^[0-9A-Za-z][0-9A-Za-z._-]*$ ]]; then
  echo "VERSION must contain only letters, numbers, '.', '_', and '-': ${VERSION}" >&2
  exit 1
fi

if ! command -v "${DOCKER}" >/dev/null 2>&1; then
  echo "Docker is required to build the static collector" >&2
  exit 1
fi

DOCKER_ARCH="$("${DOCKER}" info --format '{{.Architecture}}')"
if [[ "${DOCKER_ARCH}" != "x86_64" && "${DOCKER_ARCH}" != "amd64" ]]; then
  echo "the static collector must be built by an x86-64 Docker daemon; found ${DOCKER_ARCH}" >&2
  exit 1
fi

if [[ "${SOURCE_DATE_EPOCH}" == "0" ]] && git -C "${ROOT}" rev-parse HEAD >/dev/null 2>&1; then
  SOURCE_DATE_EPOCH="$(git -C "${ROOT}" show -s --format=%ct HEAD)"
fi
if [[ ! "${SOURCE_DATE_EPOCH}" =~ ^[0-9]+$ ]]; then
  echo "SOURCE_DATE_EPOCH must be a non-negative integer" >&2
  exit 1
fi

if [[ -z "${VCS_REF}" ]] && git -C "${ROOT}" rev-parse HEAD >/dev/null 2>&1; then
  VCS_REF="$(git -C "${ROOT}" rev-parse HEAD)"
  if [[ -n "$(git -C "${ROOT}" status --porcelain)" ]]; then
    VCS_REF="${VCS_REF}-dirty"
  fi
fi
VCS_REF="${VCS_REF:-unknown}"
if [[ "${VCS_REF}" != "unknown" && ! "${VCS_REF}" =~ ^[0-9a-f]{40}([0-9a-f]{24})?(-dirty)?$ ]]; then
  echo "VCS_REF must be a full Git object ID, optionally suffixed by '-dirty', or 'unknown'" >&2
  exit 1
fi

IMAGE="agentloupe-static:${RELEASE_VERSION}-$$"
CONTAINER=""

cleanup() {
  if [[ -n "${CONTAINER}" ]]; then
    "${DOCKER}" container rm -f "${CONTAINER}" >/dev/null 2>&1 || true
  fi
  "${DOCKER}" image rm "${IMAGE}" >/dev/null 2>&1 || true
}
trap cleanup EXIT

mkdir -p "${OUT}"

"${DOCKER}" build \
  --platform linux/amd64 \
  --target artifact \
  --build-arg "VERSION=${RELEASE_VERSION}" \
  --build-arg "SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH}" \
  --build-arg "VCS_REF=${VCS_REF}" \
  --tag "${IMAGE}" \
  "${ROOT}"

CONTAINER="$("${DOCKER}" create "${IMAGE}")"
"${DOCKER}" cp "${CONTAINER}:/out/." "${OUT}"

STEM="agentloupe-collector-${RELEASE_VERSION}-linux-x86_64"
echo "Created:"
echo "  ${OUT}/${STEM}"
echo "  ${OUT}/${STEM}.tar.gz"
echo "  ${OUT}/${STEM}-SHA256SUMS"
