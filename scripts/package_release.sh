#!/usr/bin/env bash
# Build source and demo-sample archives (and the static collector) from a committed ref.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REF="${1:-HEAD}"
VERSION="${VERSION:-v0.1.0-alpha}"
OUT="${ROOT}/release"
RELEASE_VERSION="${VERSION#v}"
PREFIX="agentloupe-${RELEASE_VERSION}"
BUILD_STATIC="${BUILD_STATIC:-1}"

if [[ ! "${RELEASE_VERSION}" =~ ^[0-9A-Za-z][0-9A-Za-z._-]*$ ]]; then
  echo "VERSION must contain only letters, numbers, '.', '_', and '-': ${VERSION}" >&2
  exit 1
fi

if [[ "${BUILD_STATIC}" != "0" && "${BUILD_STATIC}" != "1" ]]; then
  echo "BUILD_STATIC must be 0 or 1" >&2
  exit 1
fi

if [[ "${ALLOW_DIRTY:-0}" != "1" && "${REF}" == "HEAD" ]] && \
   [[ -n "$(git -C "${ROOT}" status --porcelain)" ]]; then
  echo "working tree is not clean; commit changes before packaging HEAD" >&2
  exit 1
fi

mkdir -p "${OUT}"
SOURCE_ARCHIVE="${OUT}/${PREFIX}-source.tar.gz"
SAMPLE_ARCHIVE="${OUT}/${PREFIX}-demo-sample.tar.gz"
SAMPLE_DIR="$(mktemp -d)"
trap 'rm -rf "${SAMPLE_DIR}"' EXIT

git -C "${ROOT}" archive --format=tar --prefix="${PREFIX}/" "${REF}" | gzip -n > "${SOURCE_ARCHIVE}"

SOURCE_TREE_DIR="${SAMPLE_DIR}/source"
mkdir -p "${SOURCE_TREE_DIR}"
tar -C "${SOURCE_TREE_DIR}" -xzf "${SOURCE_ARCHIVE}"
PACKAGE_ROOT="${SOURCE_TREE_DIR}/${PREFIX}"

mkdir -p "${SAMPLE_DIR}/${PREFIX}-sample"
git -C "${ROOT}" show "${REF}:examples/demo_capture.jsonl" \
  > "${SAMPLE_DIR}/${PREFIX}-sample/demo_capture.jsonl"
PYTHONPATH="${PACKAGE_ROOT}/web" python3 -m consumer.main ingest \
  "${SAMPLE_DIR}/${PREFIX}-sample/demo_capture.jsonl" --payload full \
  --db "${SAMPLE_DIR}/${PREFIX}-sample/demo_capture.db"
tar -C "${SAMPLE_DIR}" -czf "${SAMPLE_ARCHIVE}" "${PREFIX}-sample"

ARTIFACT_NAMES=(
  "$(basename "${SOURCE_ARCHIVE}")"
  "$(basename "${SAMPLE_ARCHIVE}")"
)

if [[ "${BUILD_STATIC}" == "1" ]]; then
  if [[ ! -x "${PACKAGE_ROOT}/scripts/build_static.sh" ]]; then
    echo "${REF} does not contain scripts/build_static.sh" >&2
    exit 1
  fi

  SOURCE_DATE_EPOCH="$(git -C "${ROOT}" show -s --format=%ct "${REF}^{commit}")" \
    VCS_REF="$(git -C "${ROOT}" rev-parse "${REF}^{commit}")" \
    VERSION="${VERSION}" \
    "${PACKAGE_ROOT}/scripts/build_static.sh" "${OUT}"

  STATIC_STEM="agentloupe-collector-${RELEASE_VERSION}-linux-x86_64"
  ARTIFACT_NAMES+=(
    "${STATIC_STEM}"
    "${STATIC_STEM}.tar.gz"
    "${STATIC_STEM}-SHA256SUMS"
  )
fi

CHECKSUMS="${OUT}/${PREFIX}-SHA256SUMS"
if command -v sha256sum >/dev/null 2>&1; then
  (cd "${OUT}" && sha256sum "${ARTIFACT_NAMES[@]}") > "${CHECKSUMS}"
else
  (cd "${OUT}" && shasum -a 256 "${ARTIFACT_NAMES[@]}") > "${CHECKSUMS}"
fi

echo "Created:"
for artifact in "${ARTIFACT_NAMES[@]}"; do
  echo "  ${OUT}/${artifact}"
done
echo "  ${CHECKSUMS}"
