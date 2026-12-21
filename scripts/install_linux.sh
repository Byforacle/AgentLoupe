#!/usr/bin/env bash
# Install AgentLoupe dependencies and build it from this source tree (Linux x86_64).
#
# Builds ./agentloupe-collector, installs the Python CLI and web UI into ./.venv,
# and links `agentloupe` into ~/.local/bin. Set AGENTLOUPE_SKIP_SYSTEM_PACKAGES=1
# to skip the package manager step on systems prepared by hand.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

fail() {
  echo "agentloupe install: $*" >&2
  exit 1
}

if [[ "$(uname -s)" != "Linux" ]]; then
  fail "this installer requires Linux"
fi

case "$(uname -m)" in
  x86_64|amd64) ;;
  *) fail "this installer supports Linux x86_64 only (found $(uname -m))" ;;
esac

KERNEL_RELEASE="$(uname -r)"
KERNEL_MAJOR="${KERNEL_RELEASE%%.*}"
KERNEL_REST="${KERNEL_RELEASE#*.}"
KERNEL_MINOR="${KERNEL_REST%%[^0-9]*}"
if [[ ! "${KERNEL_MAJOR}" =~ ^[0-9]+$ || ! "${KERNEL_MINOR}" =~ ^[0-9]+$ ]]; then
  fail "cannot parse kernel release ${KERNEL_RELEASE}"
fi
if (( KERNEL_MAJOR < 5 || (KERNEL_MAJOR == 5 && KERNEL_MINOR < 17) )); then
  fail "Linux 5.17 or newer is required (found ${KERNEL_RELEASE})"
fi

if [[ ! -r /sys/kernel/btf/vmlinux ]]; then
  fail "readable /sys/kernel/btf/vmlinux is required; boot a BTF-enabled kernel"
fi

SUDO=()
if (( EUID != 0 )); then
  command -v sudo >/dev/null 2>&1 || fail "sudo is required when not running as root"
  SUDO=(sudo)
fi

run_root() {
  "${SUDO[@]}" "$@"
}

install_system_packages() {
  if [[ "${AGENTLOUPE_SKIP_SYSTEM_PACKAGES:-0}" == "1" ]]; then
    echo "Skipping system package installation (AGENTLOUPE_SKIP_SYSTEM_PACKAGES=1)."
    return
  fi

  echo "Installing build and runtime packages..."
  if command -v apt-get >/dev/null 2>&1; then
    run_root apt-get update
    run_root apt-get install -y \
      build-essential clang llvm bpftool libbpf-dev libelf-dev zlib1g-dev \
      pkg-config python3 python3-venv python3-pip
  elif command -v dnf >/dev/null 2>&1; then
    run_root dnf install -y \
      gcc gcc-c++ make clang llvm bpftool libbpf-devel \
      elfutils-libelf-devel zlib-devel pkgconf-pkg-config \
      python3 python3-pip
  elif command -v yum >/dev/null 2>&1; then
    run_root yum install -y \
      gcc gcc-c++ make clang llvm bpftool libbpf-devel \
      elfutils-libelf-devel zlib-devel pkgconfig \
      python3 python3-pip
  elif command -v zypper >/dev/null 2>&1; then
    run_root zypper --non-interactive refresh
    run_root zypper --non-interactive install \
      gcc gcc-c++ make clang llvm bpftool libbpf-devel libelf-devel \
      zlib-devel pkg-config python3 python3-pip
  elif command -v pacman >/dev/null 2>&1; then
    run_root pacman -Syu --needed --noconfirm \
      base-devel clang llvm bpf libbpf libelf zlib pkgconf \
      python python-pip
  else
    fail "no supported package manager found; install the documented prerequisites and rerun with AGENTLOUPE_SKIP_SYSTEM_PACKAGES=1"
  fi
}

find_python() {
  local candidate
  if [[ -n "${PYTHON:-}" ]]; then
    candidate="${PYTHON}"
    command -v "${candidate}" >/dev/null 2>&1 || fail "PYTHON=${candidate} was not found"
    "${candidate}" -c 'import sys; raise SystemExit(sys.version_info < (3, 11))' || \
      fail "PYTHON must point to Python 3.11 or newer"
    printf '%s\n' "${candidate}"
    return
  fi

  for candidate in python3.14 python3.13 python3.12 python3.11 python3; do
    if command -v "${candidate}" >/dev/null 2>&1 && \
       "${candidate}" -c 'import sys; raise SystemExit(sys.version_info < (3, 11))'; then
      printf '%s\n' "${candidate}"
      return
    fi
  done
  fail "Python 3.11 or newer is required; install it or set PYTHON=/path/to/python"
}

install_system_packages

for command in make clang bpftool pkg-config; do
  command -v "${command}" >/dev/null 2>&1 || fail "required command not found: ${command}"
done
pkg-config --exists libbpf || fail "libbpf development files were not found by pkg-config"

PYTHON_BIN="$(find_python)"

echo "Building AgentLoupe collector..."
make -C "${ROOT}" clean
make -C "${ROOT}" agentloupe-collector

echo "Installing the agentloupe CLI and web UI into ${ROOT}/.venv..."
"${PYTHON_BIN}" -m venv "${ROOT}/.venv"
"${ROOT}/.venv/bin/python" -m pip install --upgrade pip
"${ROOT}/.venv/bin/python" -m pip install -e "${ROOT}/web"

if [[ -n "${HOME:-}" ]]; then
  mkdir -p "${HOME}/.local/bin"
  cat > "${HOME}/.local/bin/agentloupe" <<EOF
#!/usr/bin/env bash
exec "${ROOT}/.venv/bin/agentloupe" "\$@"
EOF
  chmod +x "${HOME}/.local/bin/agentloupe"
fi

echo
echo "AgentLoupe is built."
echo "Next:"
echo "  agentloupe doctor"
echo "  agentloupe record -- <your agent command>"
echo "  agentloupe serve"
echo
echo "If agentloupe is not on PATH, add ${HOME:-~}/.local/bin to PATH or run:"
echo "  ${ROOT}/.venv/bin/agentloupe doctor"
