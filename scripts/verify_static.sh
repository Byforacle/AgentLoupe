#!/usr/bin/env bash
# Verify that a release collector is a runnable, fully static x86-64 ELF.
set -euo pipefail

export LC_ALL=C

BINARY="${1:-agentloupe-collector-static}"

if [[ ! -f "${BINARY}" ]]; then
  echo "static collector not found: ${BINARY}" >&2
  exit 1
fi

for tool in file readelf; do
  if ! command -v "${tool}" >/dev/null 2>&1; then
    echo "${tool} is required to verify ${BINARY}" >&2
    exit 1
  fi
done

FILE_DESCRIPTION="$(file -b "${BINARY}")"
if [[ "${FILE_DESCRIPTION}" != *"ELF 64-bit"* || \
      "${FILE_DESCRIPTION}" != *"x86-64"* || \
      "${FILE_DESCRIPTION}" != *"statically linked"* ]]; then
  echo "unexpected collector format: ${FILE_DESCRIPTION}" >&2
  exit 1
fi

if readelf -lW "${BINARY}" | grep -q '[[:space:]]INTERP[[:space:]]'; then
  echo "${BINARY} contains a program interpreter and is not fully static" >&2
  exit 1
fi

if readelf -dW "${BINARY}" | grep -q '(NEEDED)'; then
  echo "${BINARY} contains dynamic library dependencies" >&2
  exit 1
fi

"${BINARY}" --version >/dev/null
echo "Verified static x86-64 collector: ${BINARY}"
