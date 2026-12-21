#!/usr/bin/env bash
# Release-readiness checks that run on any workstation (no eBPF needed):
# unit tests, UI syntax, license headers, private-data scan, tracked artifacts.
# The eBPF end-to-end checks are tests/e2e/run_e2e.sh (Linux, root).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON="${PYTHON:-python3}"
if [[ "${PYTHON}" == */* && "${PYTHON}" != /* ]]; then PYTHON="${PWD}/${PYTHON}"; fi
cd "${ROOT}"
export PYTHONPYCACHEPREFIX="${PYTHONPYCACHEPREFIX:-${TMPDIR:-/tmp}/agentloupe-pycache}"

files() {
  if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    git ls-files --cached --others --exclude-standard
  else
    find . -type f -not -path './.git/*' -not -path './.venv/*' -not -path './.output/*' | sed 's|^\./||'
  fi
}

echo "== Python tests =="
"${PYTHON}" -m compileall -q web/agentloupe web/consumer web/api web/tests tests/e2e
(cd web/tests && PYTHONPATH="${ROOT}/web${PYTHONPATH:+:${PYTHONPATH}}" "${PYTHON}" -m unittest discover -s . -t .)

echo "== Web UI =="
if command -v node >/dev/null 2>&1; then
  for js in web/agentloupe/ui/assets/*.js; do
    node --input-type=module --check < "${js}" || { echo "syntax error in ${js}" >&2; exit 1; }
  done
else
  echo "node not found; skipping JavaScript syntax check"
fi
if grep -nE 'innerHTML|outerHTML *=|insertAdjacentHTML|document\.write|eval\(' web/agentloupe/ui/assets/*.js; then
  echo "the UI must build DOM with h()/fill(), never from HTML strings" >&2
  exit 1
fi

echo "== License headers =="
missing=0
for path in bpf/* Makefile; do
  head -n 2 "${path}" | grep -q 'SPDX-License-Identifier:' || { echo "no SPDX header: ${path}"; missing=1; }
done
for path in LICENSE NOTICE THIRD_PARTY_NOTICES.md LICENSES/GPL-2.0-only.txt LICENSES/BSD-2-Clause.txt; do
  [[ -s "${path}" ]] || { echo "missing license file: ${path}"; missing=1; }
done
grep -q 'char LICENSE\[\] SEC("license") = "Dual BSD/GPL";' bpf/agentloupe.bpf.c \
  || { echo "BPF license string must match the file's GPL-2.0-only OR BSD-2-Clause header"; missing=1; }
(( missing == 0 )) || exit 1

echo "== Private-data and provenance scan =="
# Hosts, addresses and names from development environments must not ship.
PATTERN='39\.(96|106)\.|47\.111\.|root@[0-9]|aliyuncs|dashscope|/root/\.openclaw|OSDI|HerbertWaters|eunomia|Yusheng|AgentSight|agentsight|sk-ant-api03-[A-Za-z0-9]{20}'
hits="$(files | grep -vE '^(scripts/check_release\.sh)$' | while IFS= read -r f; do
  [[ -f "${f}" ]] && grep -InE "${PATTERN}" "${f}" /dev/null || true
done)"
if [[ -n "${hits}" ]]; then
  echo "${hits}"
  echo "private or third-party identifying strings found" >&2
  exit 1
fi

echo "== Tracked artifacts =="
if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  echo "not a git checkout; skipping (build output is expected next to an unpacked source tree)"
else
artifacts="$(git ls-files | grep -E '(^|/)(\.output|node_modules|__pycache__|\.venv|dist)/|\.(db|db-wal|db-shm|pyc|o|so|a)$|\.egg-info/|^agentloupe-collector(-static)?$|^release/|\.DS_Store$' || true)"
if [[ -n "${artifacts}" ]]; then
  echo "${artifacts}"
  echo "build artifacts or local data are tracked" >&2
  exit 1
fi
fi

echo "== Default capture scope =="
(cd web && "${PYTHON}" - <<'PY'
from consumer.live import CaptureScope, CollectorConfig
from consumer import privacy
from consumer.main import DEFAULT_RETENTION_DAYS, build_parser

record = build_parser().parse_args(["record", "--", "true"])
assert record.payload == privacy.METADATA, record.payload
assert record.host == "127.0.0.1"
assert DEFAULT_RETENTION_DAYS > 0
command = CollectorConfig(collector="c", scope=CaptureScope("tree", pid=1)).command()
assert command[1:3] == ["--target-tree", "1"], command
assert "--system-wide" not in command and "/usr/bin/node" not in command
print("record: tree scope, metadata payload, loopback UI")
PY
)

echo "Release-readiness checks passed."
