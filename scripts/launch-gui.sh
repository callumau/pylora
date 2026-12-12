#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"

PROFILE="debug"
BUILD_FLAGS=()
SKIP_BUILD=false
EXTRA_ARGS=()

usage() {
    cat <<'EOF'
Usage: scripts/launch-gui.sh [OPTIONS] [-- GUI_ARGS...]

Build the Pylora workspace (pylora-gui, pylora CLI helper, and all workspace
crates) and launch pylora-gui with the sibling pylora binary ready in the same
target directory.

The Tauri v2 frontend is built first (`npm --prefix crates/pylora-gui/ui run
build`, with `npm ci` when `node_modules` is missing) because `cargo build`
embeds `ui/dist` into the binary.

Options:
  --release     Build and run in release mode (default: debug)
  --no-build    Skip cargo build and launch the existing binary
  -h, --help    Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --release)
            PROFILE="release"
            BUILD_FLAGS+=(--release)
            shift
            ;;
        --no-build)
            SKIP_BUILD=true
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        --)
            shift
            EXTRA_ARGS+=("$@")
            break
            ;;
        *)
            echo "Error: unknown option '$1'" >&2
            usage >&2
            exit 1
            ;;
    esac
done

TARGET_DIR="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}"
BIN_DIR="${TARGET_DIR}/${PROFILE}"
GUI_BIN="${BIN_DIR}/pylora-gui"
CLI_BIN="${BIN_DIR}/pylora"

if [[ "${SKIP_BUILD}" == false ]]; then
    UI_DIR="${REPO_ROOT}/crates/pylora-gui/ui"
    echo "Building desktop UI..." >&2
    if [[ ! -d "${UI_DIR}/node_modules" ]]; then
        npm --prefix "${UI_DIR}" ci
    fi
    npm --prefix "${UI_DIR}" run build

    echo "Building workspace (${PROFILE})..." >&2
    cargo build --manifest-path "${REPO_ROOT}/Cargo.toml" --workspace "${BUILD_FLAGS[@]}"
fi

if [[ ! -x "${GUI_BIN}" ]]; then
    echo "Error: GUI binary not found or not executable: ${GUI_BIN}" >&2
    echo "Run without --no-build to compile the workspace first." >&2
    exit 1
fi

if [[ ! -x "${CLI_BIN}" ]]; then
    echo "Error: sibling CLI binary not found or not executable: ${CLI_BIN}" >&2
    echo "Run without --no-build to compile the workspace first." >&2
    exit 1
fi

echo "Launching ${GUI_BIN}..." >&2
exec "${GUI_BIN}" "${EXTRA_ARGS[@]}"
