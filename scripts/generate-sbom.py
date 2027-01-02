#!/usr/bin/env python3
"""Generate a deterministic CycloneDX 1.5 JSON SBOM for Pylora.

Uses only the Python 3 standard library plus `cargo metadata --locked`,
`Cargo.lock`, and `crates/pylora-gui/ui/package-lock.json` so SBOM generation
adds zero third-party supply-chain dependencies.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import datetime
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import urllib.parse
import uuid

SRI_ALGORITHMS: dict[str, tuple[str, int]] = {
    "sha512": ("SHA-512", 64),
    "sha384": ("SHA-384", 48),
    "sha256": ("SHA-256", 32),
    "sha1": ("SHA-1", 20),
}


def load_cargo_lock_checksums(lock_path: pathlib.Path) -> dict[tuple[str, str], str]:
    """Extract (name, version) -> sha256 hex checksums from Cargo.lock."""
    checksums: dict[tuple[str, str], str] = {}
    name: str | None = None
    version: str | None = None
    checksum: str | None = None

    def flush() -> None:
        if name and version and checksum:
            checksums[(name, version)] = checksum

    for raw_line in lock_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if line == "[[package]]":
            flush()
            name = version = checksum = None
        elif line.startswith("name = "):
            name = line.split("=", 1)[1].strip().strip('"')
        elif line.startswith("version = "):
            version = line.split("=", 1)[1].strip().strip('"')
        elif line.startswith("checksum = "):
            checksum = line.split("=", 1)[1].strip().strip('"')
    flush()
    return checksums


def load_workspace_version(repo_root: pathlib.Path) -> str:
    cargo_toml = (repo_root / "Cargo.toml").read_text(encoding="utf-8")
    match = re.search(r'(?m)^version\s*=\s*"([^"]+)"', cargo_toml)
    if not match:
        raise RuntimeError("Could not locate workspace version in Cargo.toml")
    return match.group(1)


def normalise_spdx_expression(raw: str) -> str:
    """Normalise legacy Cargo slash-separated licence strings to valid SPDX OR expressions."""
    cleaned = raw.strip()
    if "/" in cleaned:
        cleaned = re.sub(r"\s*/\s*", " OR ", cleaned)
    return re.sub(r"\s+", " ", cleaned)


def cargo_components(repo_root: pathlib.Path) -> list[dict]:
    proc = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--locked"],
        cwd=repo_root,
        check=True,
        capture_output=True,
        text=True,
    )
    metadata = json.loads(proc.stdout)
    checksums = load_cargo_lock_checksums(repo_root / "Cargo.lock")

    components: list[dict] = []
    seen: set[str] = set()
    for pkg in metadata.get("packages", []):
        source = pkg.get("source")
        if not source:
            # First-party workspace member; represented as root application.
            continue
        name = pkg["name"]
        version = pkg["version"]
        purl = f"pkg:cargo/{urllib.parse.quote(name, safe='')}@{urllib.parse.quote(version, safe='')}"
        if purl in seen:
            continue
        seen.add(purl)

        entry: dict = {
            "type": "library",
            "bom-ref": purl,
            "name": name,
            "version": version,
            "scope": "required",
            "purl": purl,
        }
        spdx_license = pkg.get("license")
        if spdx_license:
            entry["licenses"] = [{"expression": normalise_spdx_expression(spdx_license)}]
        sha256 = checksums.get((name, version))
        if sha256:
            entry["hashes"] = [{"alg": "SHA-256", "content": sha256}]
        components.append(entry)

    return components


def sri_to_cdx_hashes(integrity: str, pkg_ref: str) -> list[dict]:
    """Parse one or more whitespace-separated SRI integrity strings into CycloneDX hashes."""
    text = integrity.strip()
    if not text:
        return []

    hashes: list[dict] = []
    for token in text.split():
        if "-" not in token:
            raise ValueError(f"Malformed SRI integrity token for {pkg_ref}: {token!r}")
        alg_raw, b64_digest = token.split("-", 1)
        spec = SRI_ALGORITHMS.get(alg_raw.lower())
        if not spec:
            raise ValueError(f"Unsupported SRI algorithm {alg_raw!r} for {pkg_ref}")
        alg_name, expected_bytes = spec
        try:
            raw_bytes = base64.b64decode(b64_digest, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError(f"Invalid base64 SRI digest for {pkg_ref}") from exc
        if len(raw_bytes) != expected_bytes:
            raise ValueError(
                f"Unexpected {alg_name} digest length ({len(raw_bytes)} != {expected_bytes}) for {pkg_ref}"
            )
        hashes.append({"alg": alg_name, "content": raw_bytes.hex()})
    return hashes


def npm_name_from_lock_path(pkg_path: str) -> str:
    """Extract the npm package name (including @scope) from a lockfile key."""
    marker = "node_modules/"
    idx = pkg_path.rfind(marker)
    return pkg_path[idx + len(marker) :] if idx != -1 else pkg_path


def npm_purl(name: str, version: str) -> str:
    if name.startswith("@") and "/" in name:
        scope, pkg = name.split("/", 1)
        encoded = f"{urllib.parse.quote(scope, safe='')}/{urllib.parse.quote(pkg, safe='')}"
    else:
        encoded = urllib.parse.quote(name, safe="")
    return f"pkg:npm/{encoded}@{urllib.parse.quote(version, safe='')}"


def npm_components(lock_path: pathlib.Path) -> list[dict]:
    if not lock_path.is_file():
        raise FileNotFoundError(f"Required npm lockfile not found: {lock_path}")
    lock = json.loads(lock_path.read_text(encoding="utf-8"))
    packages = lock.get("packages", {})

    components: list[dict] = []
    seen: set[str] = set()
    for pkg_path, info in packages.items():
        if not pkg_path:
            continue
        version = info.get("version")
        if not version:
            continue
        name = info.get("name") or npm_name_from_lock_path(pkg_path)
        purl = npm_purl(name, version)
        if purl in seen:
            continue
        seen.add(purl)

        if info.get("dev") or info.get("devOptional"):
            scope = "excluded"
        elif info.get("optional"):
            scope = "optional"
        else:
            scope = "required"

        entry: dict = {
            "type": "library",
            "bom-ref": purl,
            "name": name,
            "version": version,
            "scope": scope,
            "purl": purl,
        }
        spdx_license = info.get("license")
        if spdx_license:
            entry["licenses"] = [{"expression": normalise_spdx_expression(spdx_license)}]
        cdx_hashes = sri_to_cdx_hashes(info.get("integrity", ""), purl)
        if cdx_hashes:
            entry["hashes"] = cdx_hashes
        components.append(entry)

    return components


def deterministic_timestamp(repo_root: pathlib.Path) -> datetime.datetime:
    epoch_env = os.environ.get("SOURCE_DATE_EPOCH")
    if epoch_env:
        if not epoch_env.isdigit():
            raise ValueError(f"Invalid SOURCE_DATE_EPOCH: {epoch_env!r}")
        return datetime.datetime.fromtimestamp(int(epoch_env), tz=datetime.timezone.utc)

    git_proc = subprocess.run(
        ["git", "log", "-1", "--format=%ct"],
        cwd=repo_root,
        check=False,
        capture_output=True,
        text=True,
    )
    commit_epoch = git_proc.stdout.strip()
    if git_proc.returncode == 0 and commit_epoch.isdigit():
        return datetime.datetime.fromtimestamp(int(commit_epoch), tz=datetime.timezone.utc)

    return datetime.datetime.fromtimestamp(0, tz=datetime.timezone.utc)


def build_sbom(repo_root: pathlib.Path, version_override: str | None) -> tuple[dict, int, int]:
    version = version_override or load_workspace_version(repo_root)
    rust_comps = cargo_components(repo_root)
    npm_lock = repo_root / "crates" / "pylora-gui" / "ui" / "package-lock.json"
    js_comps = npm_components(npm_lock)

    components = sorted(rust_comps + js_comps, key=lambda item: item["bom-ref"])
    now = deterministic_timestamp(repo_root)

    components_digest = hashlib.sha256(
        json.dumps(components, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    serial_seed = f"pylora:{version}:{components_digest}"
    serial = f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, serial_seed)}"

    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "timestamp": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": [
                {
                    "vendor": "Pylora",
                    "name": "scripts/generate-sbom.py",
                    "version": version,
                }
            ],
            "component": {
                "type": "application",
                "bom-ref": f"pkg:generic/pylora@{version}",
                "name": "pylora",
                "version": version,
                "licenses": [{"expression": "GPL-3.0-only"}],
            },
        },
        "components": components,
    }
    return sbom, len(rust_comps), len(js_comps)


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate a CycloneDX 1.5 SBOM for Pylora.")
    parser.add_argument("--repo-root", type=pathlib.Path, default=pathlib.Path("."))
    parser.add_argument("--output", type=pathlib.Path, required=True)
    parser.add_argument("--version", type=str, default=None)
    args = parser.parse_args()

    repo_root = args.repo_root.resolve()
    sbom, rust_count, npm_count = build_sbom(repo_root, args.version)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")
    print(
        f"Wrote CycloneDX 1.5 SBOM to {args.output} "
        f"({rust_count} Rust crates, {npm_count} npm packages, "
        f"{len(sbom['components'])} total components).",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
