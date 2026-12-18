#!/usr/bin/env bash
# Local offline signing and publication of Pylora release artifacts.
set -euo pipefail
umask 077

REPO="callumau/pylora"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OP_ITEM="${PYLORA_OP_SIGNING_ITEM:-pylora (signing keys)}"
TAURI_CLI_VERSION="${TAURI_CLI_VERSION:-2.13.1}"
BUMP=""
TAG=""
BUILD=0
CHANNEL=""
SKIP_ATTESTATION=0
DRY_RUN=0

usage() {
  cat <<'EOF'
Usage: scripts/release-sign-and-publish.sh [OPTIONS]

Offline-sign a Pylora draft release with 1Password-held keys and publish it.

Options:
  --bump <patch|minor>            Trigger release.yml for the given bump, wait for it,
                                  and operate on the newest matching draft release tag.
  --tag <vX.Y.Z>                  Operate on a specific release tag.
  --build                         With --tag, trigger release.yml (bump=custom) and wait
                                  for completion before downloading artifacts.
  --channel <stable|prerelease>   Update channel (default: prerelease for v0.* or tags
                                  containing '-', otherwise stable).
  --op-item <name>                1Password item title
                                  (default: ${PYLORA_OP_SIGNING_ITEM:-pylora (signing keys)}).
  --repo <owner/name>             GitHub repository (default: callumau/pylora).
  --skip-attestation              Skip gh attestation verify (SLSA provenance).
  --dry-run                       Download, verify, fetch keys, sign, and self-verify,
                                  but do not upload or publish the release.
  -h, --help                      Show this help and exit.

Environment:
  PYLORA_OP_SIGNING_ITEM          Default 1Password item title for signing keys.
EOF
}

die() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

require_value() {
  local flag="$1"
  local value="${2:-}"
  [[ -n "$value" ]] || die "missing value for $flag"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --bump)
      require_value "$1" "${2:-}"
      BUMP="$2"
      shift 2
      ;;
    --tag)
      require_value "$1" "${2:-}"
      TAG="$2"
      shift 2
      ;;
    --build)
      BUILD=1
      shift
      ;;
    --channel)
      require_value "$1" "${2:-}"
      CHANNEL="$2"
      shift 2
      ;;
    --op-item)
      require_value "$1" "${2:-}"
      OP_ITEM="$2"
      shift 2
      ;;
    --repo)
      require_value "$1" "${2:-}"
      REPO="$2"
      shift 2
      ;;
    --skip-attestation)
      SKIP_ATTESTATION=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "unknown argument: $1 (try --help)"
      ;;
  esac
done

if [[ -n "$BUMP" && -n "$TAG" ]]; then
  die "--bump and --tag cannot be used together"
fi
if [[ -z "$BUMP" && -z "$TAG" ]]; then
  die "one of --bump or --tag is required"
fi
if [[ -n "$BUMP" && "$BUMP" != "patch" && "$BUMP" != "minor" ]]; then
  die "--bump must be 'patch' or 'minor'"
fi
if [[ "$BUILD" -eq 1 && -z "$TAG" ]]; then
  die "--build requires --tag <vX.Y.Z>"
fi
if [[ -n "$CHANNEL" && "$CHANNEL" != "stable" && "$CHANNEL" != "prerelease" ]]; then
  die "--channel must be 'stable' or 'prerelease'"
fi

for tool in gh op jq cargo; do
  command -v "$tool" >/dev/null 2>&1 || die "required tool not found on PATH: $tool"
done

resolve_tauri_cli() {
  local candidate
  if [[ -n "${TAURI_CLI_BIN:-}" ]]; then
    [[ -x "$TAURI_CLI_BIN" ]] || die "TAURI_CLI_BIN is not executable: $TAURI_CLI_BIN"
    printf '%s\n' "$TAURI_CLI_BIN"
    return 0
  fi
  for candidate in \
    "${REPO_ROOT}/crates/pylora-gui/ui/node_modules/.bin/tauri" \
    "$(command -v cargo-tauri 2>/dev/null || true)" \
    "$(command -v tauri 2>/dev/null || true)"; do
    if [[ -n "$candidate" && -x "$candidate" ]]; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done
  die "pinned Tauri CLI not found; install it first (e.g. npm --prefix crates/pylora-gui/ui ci --ignore-scripts with @tauri-apps/cli pinned, or cargo install tauri-cli --version '=2.13.1' --locked), or set TAURI_CLI_BIN"
}

TAURI_CLI="$(resolve_tauri_cli)"
TAURI_CLI_ACTUAL_VERSION="$("$TAURI_CLI" --version 2>/dev/null || true)"
[[ "$TAURI_CLI_ACTUAL_VERSION" == *"$TAURI_CLI_VERSION"* ]] \
  || die "unexpected Tauri CLI version: expected $TAURI_CLI_VERSION, got '${TAURI_CLI_ACTUAL_VERSION:-unknown}'"

TAG_RE='^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'

if [[ -n "$TAG" && ! "$TAG" =~ $TAG_RE ]]; then
  die "invalid tag '$TAG' (expected vX.Y.Z or vX.Y.Z-prerelease)"
fi

WORK="$(mktemp -d)"
chmod 700 "$WORK"

cleanup() {
  local key
  for key in "$WORK/pqc-signing-key.json" "$WORK/tauri-updater.key"; do
    if [[ -f "$key" ]]; then
      if command -v shred >/dev/null 2>&1; then
        shred -u "$key" 2>/dev/null || rm -f "$key"
      else
        rm -f "$key"
      fi
    fi
  done
  rm -rf "$WORK"
}
trap cleanup EXIT INT TERM

trigger_workflow_and_wait() {
  local before_id run_id i
  before_id="$(gh run list --workflow release.yml --repo "$REPO" --limit 1 \
    --json databaseId --jq '.[0].databaseId // 0')"
  before_id="${before_id:-0}"

  gh workflow run release.yml --repo "$REPO" "$@"

  run_id=""
  for i in $(seq 1 30); do
    sleep 1
    run_id="$(gh run list --workflow release.yml --repo "$REPO" --limit 5 \
      --json databaseId \
      | jq --argjson before "$before_id" '[.[].databaseId | select(. > $before)] | max // empty')"
    if [[ -n "$run_id" ]]; then
      break
    fi
  done
  [[ -n "$run_id" ]] || die "timed out waiting for a new release.yml workflow run"

  gh run watch "$run_id" --repo "$REPO" --exit-status
}

# Step 1 (optional build): trigger release.yml and wait for completion.
if [[ -n "$BUMP" ]]; then
  trigger_workflow_and_wait -f "bump=$BUMP"
  TAG="$(gh release list --repo "$REPO" --limit 20 \
    --json tagName,isDraft,createdAt \
    | jq -r 'map(select(.isDraft == true and (.tagName | test("^v[0-9]+\\.[0-9]+\\.[0-9]+$"))))
             | sort_by(.createdAt) | last | .tagName // empty')"
  [[ -n "$TAG" ]] || die "no draft release tag found after workflow completed"
  printf 'Resolved draft release tag: %s\n' "$TAG"
elif [[ "$BUILD" -eq 1 ]]; then
  trigger_workflow_and_wait -f "bump=custom" -f "tag=$TAG"
fi

[[ "$TAG" =~ $TAG_RE ]] || die "invalid tag '$TAG' (expected vX.Y.Z or vX.Y.Z-prerelease)"

VER="${TAG#v}"

if [[ -z "$CHANNEL" ]]; then
  if [[ "$TAG" == v0.* ]] || [[ "$TAG" == *-* ]]; then
    CHANNEL="prerelease"
  else
    CHANNEL="stable"
  fi
fi

# Step 2: download draft release assets into the ephemeral workspace.
mkdir -p "$WORK/artifacts" "$WORK/signed"
gh release download "$TAG" --repo "$REPO" --dir "$WORK/artifacts"

UPDATER_SPECS=(
  "darwin-aarch64:Pylora_${VER}_aarch64.app.tar.gz"
  "darwin-x86_64:Pylora_${VER}_x64.app.tar.gz"
  "windows-x86_64:Pylora_${VER}_x64-setup.exe"
  "linux-x86_64:Pylora_${VER}_amd64.AppImage"
)

TARGETS=()
ARTIFACT_PATHS=()
for spec in "${UPDATER_SPECS[@]}"; do
  target="${spec%%:*}"
  name="${spec#*:}"
  path="$WORK/artifacts/$name"
  if [[ -f "$path" ]]; then
    TARGETS+=("$target")
    ARTIFACT_PATHS+=("$path")
  fi
done

if [[ "${#ARTIFACT_PATHS[@]}" -eq 0 ]]; then
  die "no updater artifacts found in $WORK/artifacts for version $VER"
fi

# Step 3: verify SLSA build provenance on every discovered updater artifact.
if [[ "$SKIP_ATTESTATION" -eq 0 ]]; then
  IS_PRIVATE="$(gh repo view "$REPO" --json isPrivate --jq '.isPrivate' 2>/dev/null || printf 'false')"
  if [[ "$IS_PRIVATE" == "true" ]]; then
    printf 'Repository %s is private; skipping GitHub Artifact Attestation check (auto-enables when public)\n' "$REPO"
  else
    for path in "${ARTIFACT_PATHS[@]}"; do
      printf 'Verifying SLSA provenance: %s\n' "$(basename "$path")"
      gh attestation verify "$path" --repo "$REPO"
    done
  fi
else
  printf 'Skipping SLSA provenance verification (--skip-attestation)\n'
fi

# Step 4: fetch offline signing keys from 1Password into ephemeral 0600 files.
ITEM_JSON="$(op item get "$OP_ITEM" --format json)" \
  || die "failed to read 1Password item '$OP_ITEM'"

jq -j '.fields[]? | select(.label == "pqc-signing-key") | .value // empty' \
  <<<"$ITEM_JSON" > "$WORK/pqc-signing-key.json" \
  || die "failed to extract pqc-signing-key from 1Password item '$OP_ITEM'"
chmod 600 "$WORK/pqc-signing-key.json"

jq -j '.fields[]? | select(.label == "tauri-updater.key") | .value // empty' \
  <<<"$ITEM_JSON" > "$WORK/tauri-updater.key" \
  || die "failed to extract tauri-updater.key from 1Password item '$OP_ITEM'"
chmod 600 "$WORK/tauri-updater.key"

unset ITEM_JSON

[[ -s "$WORK/pqc-signing-key.json" ]] \
  || die "pqc-signing-key field is missing or empty in 1Password item '$OP_ITEM'"
[[ -s "$WORK/tauri-updater.key" ]] \
  || die "tauri-updater.key field is missing or empty in 1Password item '$OP_ITEM'"

# Step 5: sign updater artifacts with Tauri minisign, then sign the PQC manifest.
MINISIGN_ARGS=()
for idx in "${!ARTIFACT_PATHS[@]}"; do
  path="${ARTIFACT_PATHS[$idx]}"
  target="${TARGETS[$idx]}"
  printf 'Signing updater artifact (%s): %s\n' "$target" "$(basename "$path")"
  TAURI_SIGNING_PRIVATE_KEY_PASSWORD="${TAURI_SIGNING_PRIVATE_KEY_PASSWORD:-}" \
    "$TAURI_CLI" signer sign -f "$WORK/tauri-updater.key" --app-version "$VER" "$path"
  [[ -f "${path}.sig" ]] || die "expected signature file was not created: ${path}.sig"
  MINISIGN_ARGS+=("--minisign-sig" "${target}=${path}.sig")
done

cargo run --quiet --locked -p pylora-cli -- release sign \
  --version "$VER" \
  --key "$WORK/pqc-signing-key.json" \
  --artifacts-dir "$WORK/artifacts" \
  --out-dir "$WORK/signed" \
  --channel "$CHANNEL" \
  --changelog CHANGELOG.md \
  "${MINISIGN_ARGS[@]}"

# Step 6: self-verify the signature against the repository's pinned public keys.
jq '.pqcKeys' crates/pylora-gui/release-keys.json > "$WORK/pqc-pubkeys.json" \
  || die "failed to extract pinned pqcKeys from crates/pylora-gui/release-keys.json"
[[ -s "$WORK/pqc-pubkeys.json" ]] \
  || die "pinned pqcKeys in crates/pylora-gui/release-keys.json are empty"

cargo run --quiet --locked -p pylora-cli -- release verify \
  --manifest "$WORK/signed/update-manifest.json" \
  --sig "$WORK/signed/update-manifest.sig" \
  --pubkey "$WORK/pqc-pubkeys.json" \
  --current-version 0.0.0 \
  --artifacts-dir "$WORK/artifacts"

# Step 7: upload signed metadata and publish the draft release.
if [[ "$DRY_RUN" -eq 1 ]]; then
  printf 'Dry run complete: skipped upload and publication for %s\n' "$TAG"
  exit 0
fi

UPLOAD_FILES=(
  "$WORK/signed/update-manifest.json"
  "$WORK/signed/update-manifest.sig"
)
if [[ -f "$WORK/signed/latest.json" ]]; then
  UPLOAD_FILES+=("$WORK/signed/latest.json")
fi

gh release upload "$TAG" "${UPLOAD_FILES[@]}" --clobber --repo "$REPO"
gh release edit "$TAG" --draft=false --repo "$REPO"
printf 'Published release %s\n' "$TAG"
