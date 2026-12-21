#!/usr/bin/env bash
# End-to-end checks on a Linux host with eBPF (run as root, or a user with sudo).
#
#   tests/e2e/run_e2e.sh
#   CLAUDE_BIN=/path/to/claude tests/e2e/run_e2e.sh    # also record real Claude Code
#   REAL_AGENT_CMD='openclaw agent --local --message "hi"' tests/e2e/run_e2e.sh
#
# Covers: scope isolation (an unrelated TLS process on the same host is never
# captured), command-tree capture, capture ids (two runs that both start at
# chain_id 1 do not overwrite each other), payload modes and file permissions,
# the collector's refusal to run without a scope, API authentication, and path
# traversal against the running web server.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
FIXTURE="${ROOT}/tests/e2e/tls_fixture.py"
COLLECTOR="${COLLECTOR:-${ROOT}/agentloupe-collector}"
AGENTLOUPE="${AGENTLOUPE:-${ROOT}/.venv/bin/agentloupe}"
PYTHON="${PYTHON:-python3}"
# Not /tmp: on many distributions it is a tmpfs, and RAM is tight on small hosts.
WORK="$(mktemp -d "${E2E_TMPDIR:-/var/tmp}/agentloupe-e2e.XXXXXX")"
DB="${WORK}/data/e2e.db"
PORT="${PORT:-7411}"
TOKEN="e2e-$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')"
RUN="$(head -c 6 /dev/urandom | od -An -tx1 | tr -d ' \n')"
TARGET="TARGET_${RUN}"
CHILD="CHILD_${RUN}"
NOISE="NOISE_${RUN}"
PIDS=()

export AGENTLOUPE_HOME="${WORK}/home"
export AGENTLOUPE_ALLOW_ROOT_TARGET=1

pass() { printf 'ok   %s\n' "$*"; }
fail() { printf 'FAIL %s\n' "$*" >&2; exit 1; }
cleanup() {
  for pid in "${PIDS[@]}"; do kill "${pid}" 2>/dev/null || true; done
  wait 2>/dev/null || true
  if [[ "${KEEP_WORK:-0}" != "1" ]]; then rm -rf "${WORK}"; else echo "work dir: ${WORK}"; fi
}
trap cleanup EXIT

[[ "$(uname -s)" == "Linux" ]] || fail "Linux is required"
[[ -x "${COLLECTOR}" ]] || fail "collector not built: run make"
[[ -x "${AGENTLOUPE}" ]] || AGENTLOUPE="$(command -v agentloupe || true)"
[[ -n "${AGENTLOUPE}" ]] || fail "agentloupe CLI not found (install with scripts/install_linux.sh)"
if (( EUID != 0 )); then sudo -n true 2>/dev/null || fail "run as root or with passwordless sudo"; fi

sql() { "${PYTHON}" - "${DB}" "$@" <<'PY'
import sqlite3, sys
conn = sqlite3.connect(sys.argv[1])
for row in conn.execute(sys.argv[2], sys.argv[3:]):
    print("|".join("" if v is None else str(v) for v in row))
PY
}

echo "== fixtures =="
"${PYTHON}" "${FIXTURE}" server --port-file "${WORK}/port" &
PIDS+=($!)
for _ in $(seq 50); do [[ -s "${WORK}/port" ]] && break; sleep 0.2; done
[[ -s "${WORK}/port" ]] || fail "fixture server did not start"
SERVER_PID="${PIDS[0]}"
FIXTURE_MARKER="${NOISE}" "${PYTHON}" "${FIXTURE}" client --port-file "${WORK}/port" --count 400 --interval 0.1 >/dev/null &
NOISE_PID=$!
PIDS+=("${NOISE_PID}")
pass "local HTTPS model fixture on port $(cat "${WORK}/port"); unrelated TLS client pid ${NOISE_PID}"

echo "== scope is mandatory =="
set +e
"${COLLECTOR}" >/dev/null 2>"${WORK}/noscope.err"; code=$?
set -e
[[ ${code} -ne 0 ]] && grep -q "refusing to capture without a scope" "${WORK}/noscope.err" \
  || fail "collector started without a scope"
pass "collector refuses to start without a scope (exit ${code})"
set +e
"${AGENTLOUPE}" live --db "${DB}" >/dev/null 2>"${WORK}/live.err"; code=$?
set -e
[[ ${code} -eq 2 ]] && grep -q "needs a scope" "${WORK}/live.err" || fail "agentloupe live started without a scope"
pass "agentloupe live refuses to start without a scope"

echo "== record: redacted payload =="
FIXTURE_MARKER="${TARGET}" FIXTURE_CHILD_MARKER="${CHILD}" \
  "${AGENTLOUPE}" record --db "${DB}" --payload redacted --collector "${COLLECTOR}" --quiet-collector -- \
  "${PYTHON}" "${FIXTURE}" client --port-file "${WORK}/port" --count 2 \
  2>"${WORK}/record1.err" || { cat "${WORK}/record1.err" >&2; fail "record failed"; }
grep -q "Captured 3 model calls" "${WORK}/record1.err" || { cat "${WORK}/record1.err" >&2; fail "expected 3 model calls"; }
CAP1="$(sql "SELECT id FROM captures ORDER BY started_at_ms LIMIT 1")"
pass "record captured the target and its child: 3 model calls in ${CAP1}"

DUMP="${WORK}/dump1.txt"
"${PYTHON}" -c "import sqlite3,sys; print('\n'.join(sqlite3.connect(sys.argv[1]).iterdump()))" "${DB}" > "${DUMP}"
grep -q "${TARGET}" "${DUMP}" || fail "target prompt text missing from a redacted capture"
grep -q "${CHILD}" "${DUMP}" || fail "child process prompt missing: descendants are not in scope"
! grep -q "${NOISE}" "${DUMP}" || fail "unrelated TLS process was captured"
! grep -q "sk-ant-fixture-secret" "${DUMP}" || fail "API key stored in redacted mode"
pass "unrelated TLS process not captured; child captured; API key masked"

PIDS_SEEN="$(sql "SELECT DISTINCT pid FROM llm_calls")"
for pid in ${PIDS_SEEN}; do
  [[ "${pid}" != "${NOISE_PID}" && "${pid}" != "${SERVER_PID}" ]] || fail "llm call from out-of-scope pid ${pid}"
done
pass "model calls only from the recorded tree (pids: $(echo ${PIDS_SEEN}))"

mode() { stat -c '%a' "$1"; }
[[ "$(mode "${DB}")" == "600" ]] || fail "database mode is $(mode "${DB}")"
[[ "$(mode "$(dirname "${DB}")")" == "700" ]] || fail "database directory mode is $(mode "$(dirname "${DB}")")"
for side in "${DB}-wal" "${DB}-shm"; do
  [[ ! -e "${side}" || "$(mode "${side}")" == "600" ]] || fail "${side} mode is $(mode "${side}")"
done
pass "database files 0600, directory 0700"

echo "== record again: metadata payload (default), same database =="
FIXTURE_MARKER="META_${RUN}" \
  "${AGENTLOUPE}" record --db "${DB}" --collector "${COLLECTOR}" --quiet-collector -- \
  "${PYTHON}" "${FIXTURE}" client --port-file "${WORK}/port" --count 3 \
  2>"${WORK}/record2.err" || { cat "${WORK}/record2.err" >&2; fail "second record failed"; }
CAP2="$(sql "SELECT id FROM captures ORDER BY started_at_ms DESC LIMIT 1")"
[[ "${CAP1}" != "${CAP2}" ]] || fail "second run reused the capture id"
[[ "$(sql "SELECT COUNT(*) FROM llm_calls")" == "6" ]] || fail "expected 6 calls across two captures, got $(sql "SELECT COUNT(*) FROM llm_calls")"
both="$(sql "SELECT COUNT(DISTINCT capture_id) FROM llm_calls WHERE chain_id = 1")"
[[ "${both}" == "2" ]] || fail "chain_id 1 exists in ${both} capture(s); a run overwrote the other"
pass "two captures both start at chain_id 1 and keep all 6 calls"
leaked="$(sql "SELECT (SELECT COUNT(*) FROM audit_events WHERE capture_id = ? AND details_json LIKE ?)
  + (SELECT COUNT(*) FROM llm_calls WHERE capture_id = ? AND (request_body_json LIKE ? OR response_body_json LIKE ?))" \
  "${CAP2}" "%META_${RUN}%" "${CAP2}" "%META_${RUN}%" "%META_${RUN}%")"
[[ "${leaked}" == "0" ]] || fail "metadata capture stored prompt text"
pass "metadata capture stores no prompt text"

echo "== effects outside the recorded tree, after the command exits =="
# The recorded command acts on a tool call by writing a file and exits. A
# process started independently (outside the tree, like a scanner or a cron
# job) reads that file a few seconds later. Syscall tracing is machine-wide,
# so the reader inherits the chain label and appears in the same capture.
OUT_FILE="${WORK}/agent-output.txt"
( until [[ -s "${OUT_FILE}" ]]; do sleep 0.2; done; sleep 3; exec cat "${OUT_FILE}" ) >/dev/null &
READER_SHELL=$!
PIDS+=("${READER_SHELL}")
FIXTURE_MARKER="TOOL_${RUN}" \
  "${AGENTLOUPE}" record --db "${DB}" --collector "${COLLECTOR}" --quiet-collector --linger 8 -- \
  "${PYTHON}" "${FIXTURE}" client --port-file "${WORK}/port" --tools --write-file "${OUT_FILE}" \
  2>"${WORK}/record3.err" || { cat "${WORK}/record3.err" >&2; fail "tool record failed"; }
wait "${READER_SHELL}" 2>/dev/null || true
CAP3="$(sql "SELECT id FROM captures ORDER BY started_at_ms DESC LIMIT 1")"
writer="$(sql "SELECT COUNT(*) FROM audit_events WHERE capture_id = ? AND audit_type LIKE 'prop_r4%' AND target = ?" "${CAP3}" "${OUT_FILE}")"
reader="$(sql "SELECT comm || ' ' || pid FROM audit_events WHERE capture_id = ? AND audit_type LIKE 'prop_r8%' AND target = ? LIMIT 1" "${CAP3}" "${OUT_FILE}")"
[[ "${writer}" -ge 1 ]] || fail "the recorded command's labelled write to ${OUT_FILE} was not seen"
[[ "${reader}" == cat* && "${reader#cat }" == "${READER_SHELL}" ]] \
  || fail "the independent reader was not linked (got '${reader}', expected cat ${READER_SHELL})"
pass "an independent process (cat ${READER_SHELL}) that read the agent's file 3 s after it exited joined the chain"

echo "== web server =="
AGENTLOUPE_TOKEN="${TOKEN}" "${AGENTLOUPE}" serve --db "${DB}" --port "${PORT}" >"${WORK}/serve.log" 2>&1 &
SERVE_PID=$!
PIDS+=("${SERVE_PID}")
for _ in $(seq 50); do curl -s -o /dev/null "http://127.0.0.1:${PORT}/api/v1/healthz" && break; sleep 0.2; done
http() { curl -s -o "${WORK}/body" -w '%{http_code}' --path-as-is "$@"; }
[[ "$(http "http://127.0.0.1:${PORT}/api/v1/captures")" == "401" ]] || fail "API answered without a token"
[[ "$(http -H "Authorization: Bearer wrong" "http://127.0.0.1:${PORT}/api/v1/captures")" == "401" ]] || fail "wrong token accepted"
[[ "$(http -H "Authorization: Bearer ${TOKEN}" "http://127.0.0.1:${PORT}/api/v1/captures")" == "200" ]] || fail "token rejected"
grep -q "${CAP2}" "${WORK}/body" || fail "capture list incomplete"
[[ "$(http -H "Authorization: Bearer ${TOKEN}" "http://127.0.0.1:${PORT}/timeline")" == "200" ]] && grep -q AgentLoupe "${WORK}/body" \
  || fail "UI page not served"
pass "token required; UI and API served with it"
for path in \
  "/assets/../../../../../../etc/passwd" \
  "/assets/%2e%2e/%2e%2e/%2e%2e/%2e%2e/%2e%2e/etc/passwd" \
  "/assets/..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd" \
  "/assets/%252e%252e/%252e%252e/etc/passwd" \
  "/assets/%2fetc%2fpasswd" \
  "/../../../../etc/passwd" \
  "/timeline/../../../../etc/passwd" \
  "/assets/..%5c..%5cetc%5cpasswd"; do
  status="$(http -H "Authorization: Bearer ${TOKEN}" "http://127.0.0.1:${PORT}${path}")"
  [[ "${status}" == "404" || "${status}" == "400" ]] || fail "traversal ${path} answered ${status}"
  ! grep -q "root:" "${WORK}/body" || fail "traversal ${path} returned /etc/passwd"
done
pass "path traversal attempts answered 400/404 without file contents"
set +e
"${AGENTLOUPE}" serve --db "${DB}" --host 0.0.0.0 --no-auth --port "$((PORT + 1))" >/dev/null 2>&1 &
p=$!; sleep 2
kill -0 "${p}" 2>/dev/null && { kill "${p}"; fail "unauthenticated network bind was allowed"; }
set -e
pass "unauthenticated non-loopback bind refused"
kill "${SERVE_PID}" 2>/dev/null || true

echo "== live --pid: attach to a running process =="
LIVE_PORT="$((PORT + 2))"
FIXTURE_MARKER="LIVE_${RUN}" "${PYTHON}" "${FIXTURE}" client --port-file "${WORK}/port" --count 60 --interval 0.25 >/dev/null &
LIVE_TARGET=$!
PIDS+=("${LIVE_TARGET}")
FIXTURE_MARKER="LIVENOISE_${RUN}" "${PYTHON}" "${FIXTURE}" client --port-file "${WORK}/port" --count 60 --interval 0.25 >/dev/null &
PIDS+=($!)
AGENTLOUPE_TOKEN="${TOKEN}" "${AGENTLOUPE}" live --pid "${LIVE_TARGET}" --db "${DB}" --port "${LIVE_PORT}" \
  --collector "${COLLECTOR}" >"${WORK}/live.log" 2>&1 &
LIVE_PID=$!
PIDS+=("${LIVE_PID}")
auth=(-H "Authorization: Bearer ${TOKEN}")
ready=""
for _ in $(seq 60); do
  sleep 0.5
  status="$(curl -s "${auth[@]}" "http://127.0.0.1:${LIVE_PORT}/api/v1/live/status" || true)"
  if "${PYTHON}" -c 'import json,sys; s=json.loads(sys.argv[1]); sys.exit(0 if s.get("collector_ready") and s.get("records_ingested",0) > 0 else 1)' "${status}" 2>/dev/null; then
    ready=1; break
  fi
done
[[ -n "${ready}" ]] || { tail -20 "${WORK}/live.log" >&2; fail "live capture did not ingest records"; }
"${PYTHON}" - "${status}" "${LIVE_TARGET}" <<'PY' || fail "live status does not show the pid scope"
import json, sys
s = json.loads(sys.argv[1])
assert s["scope"] == {"mode": "tree", "pid": int(sys.argv[2])}, s["scope"]
assert s["payload_mode"] == "metadata", s["payload_mode"]
PY
sleep 2
curl -s "${auth[@]}" "http://127.0.0.1:${LIVE_PORT}/api/v1/snapshot" > "${WORK}/live-snapshot.json"
"${PYTHON}" - "${WORK}/live-snapshot.json" "${LIVE_TARGET}" <<'PY' || fail "live snapshot is wrong"
import json, sys
snap = json.load(open(sys.argv[1]))
assert snap["capture"]["kind"] == "live", snap["capture"]
assert snap["summary"]["llm_calls"] > 0, snap["summary"]
pids = {e["pid"] for e in snap["audit_events"] if e["audit_type"] in ("llm_prompt", "llm_response")}
assert pids == {int(sys.argv[2])}, pids
PY
curl -s -N --max-time 2 "${auth[@]}" "http://127.0.0.1:${LIVE_PORT}/api/v1/live/events" > "${WORK}/sse.txt" || true
grep -q "event: revision" "${WORK}/sse.txt" || fail "live event stream sent nothing"
kill -INT "${LIVE_PID}"
for _ in $(seq 40); do kill -0 "${LIVE_PID}" 2>/dev/null || break; sleep 0.25; done
! kill -0 "${LIVE_PID}" 2>/dev/null || fail "live did not stop on Ctrl-C"
LIVECAP="$(sql "SELECT id FROM captures WHERE kind = 'live' ORDER BY started_at_ms DESC LIMIT 1")"
[[ "$(sql "SELECT status FROM captures WHERE id = ?" "${LIVECAP}")" == "complete" ]] || fail "live capture not marked complete"
[[ "$(sql "SELECT COUNT(*) FROM audit_events WHERE capture_id = ? AND pid != ? AND audit_type LIKE 'llm_%'" "${LIVECAP}" "${LIVE_TARGET}")" == "0" ]] \
  || fail "live capture contains another process's model calls"
pass "live --pid captured only pid ${LIVE_TARGET}; status, snapshot and event stream served; clean stop"

echo "== export, prune =="
"${AGENTLOUPE}" captures export "${CAP1}" --db "${DB}" -o "${WORK}/export.json" --payload metadata 2>/dev/null
[[ "$(mode "${WORK}/export.json")" == "600" ]] || fail "export mode is $(mode "${WORK}/export.json")"
! grep -q "${TARGET}" "${WORK}/export.json" || fail "metadata export contains prompt text"
pass "metadata export of a redacted capture: mode 0600, no prompt text"
"${AGENTLOUPE}" captures delete "${CAP1}" --db "${DB}" 2>/dev/null
[[ "$(sql "SELECT COUNT(*) FROM llm_calls WHERE capture_id = ?" "${CAP1}")" == "0" ]] || fail "delete left rows behind"
pass "capture delete removes its rows"

if [[ -n "${CLAUDE_BIN:-}" ]]; then
  echo "== real Claude Code against the local model endpoint =="
  # Claude Code (Bun) carries a stripped BoringSSL; the fixture asks it to run
  # one Bash command, so the capture must show the call, the tool and the exec.
  avail_mb=$(( $(awk '/MemAvailable/ {print $2}' /proc/meminfo) / 1024 ))
  (( avail_mb >= 900 )) || fail "only ${avail_mb} MB available; Claude Code needs ~900 MB headroom"
  # Keep Claude Code in a memory-capped cgroup so a runaway cannot starve the host.
  cap=()
  if command -v systemd-run >/dev/null 2>&1; then
    cap=(systemd-run --scope --quiet -p MemoryMax=800M -p MemorySwapMax=0)
  fi
  mkdir -p "${WORK}/cc-home"
  (cd "${WORK}" && HOME="${WORK}/cc-home" ANTHROPIC_BASE_URL="https://127.0.0.1:$(cat "${WORK}/port")" \
    ANTHROPIC_API_KEY="sk-ant-fixture-key" NODE_TLS_REJECT_UNAUTHORIZED=0 \
    CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 DISABLE_AUTOUPDATER=1 \
    timeout 240 "${AGENTLOUPE}" record --db "${DB}" --collector "${COLLECTOR}" --payload redacted --quiet-collector \
    --binary-path "${CLAUDE_BIN}" -- \
    "${cap[@]}" "${CLAUDE_BIN}" -p "List the current directory." --allowedTools "Bash(ls:*)" --max-turns 3 \
    >"${WORK}/claude.out" 2>"${WORK}/claude.err") || true
  grep -q "stripped BoringSSL" "${AGENTLOUPE_HOME}/collector.log" || { tail "${WORK}/claude.err" >&2; fail "BoringSSL entry points not found in ${CLAUDE_BIN}"; }
  CC="$(sql "SELECT id FROM captures ORDER BY started_at_ms DESC LIMIT 1")"
  calls="$(sql "SELECT COUNT(*) FROM llm_calls WHERE capture_id = ?" "${CC}")"
  tools="$(sql "SELECT COUNT(*) FROM tool_calls WHERE capture_id = ? AND tool_name = 'Bash'" "${CC}")"
  execs="$(sql "SELECT COUNT(*) FROM audit_events WHERE capture_id = ? AND audit_type LIKE 'prop_r6%' AND comm = 'ls' AND chain_id IS NOT NULL" "${CC}")"
  [[ "${calls}" -ge 2 && "${tools}" -ge 1 && "${execs}" -ge 1 ]] \
    || { tail "${WORK}/claude.err" >&2; fail "Claude Code capture: calls=${calls} bash_tools=${tools} ls_execs=${execs}"; }
  pass "Claude Code: ${calls} model calls, Bash tool call, and the ls exec it caused (chain-labelled)"
fi

if [[ -n "${REAL_AGENT_CMD:-}" ]]; then
  echo "== real agent =="
  eval "set -- ${REAL_AGENT_CMD}"
  "${AGENTLOUPE}" record --db "${DB}" --collector "${COLLECTOR}" --quiet-collector -- "$@" \
    >"${WORK}/agent.out" 2>"${WORK}/agent.err" || true
  calls="$(sed -n 's/^Captured \([0-9]*\) model calls.*/\1/p' "${WORK}/agent.err")"
  [[ -n "${calls}" && "${calls}" -gt 0 ]] || { tail -20 "${WORK}/agent.err" >&2; fail "no model calls from the real agent"; }
  CAP3="$(sql "SELECT id FROM captures ORDER BY started_at_ms DESC LIMIT 1")"
  pass "real agent: ${calls} model calls, $(sql "SELECT COUNT(*) FROM process_nodes WHERE capture_id = ?" "${CAP3}") processes in ${CAP3}"
fi

echo "E2E passed."
