"""Validate the immutable frontend build packaged with a release."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def canonical_dist_files(dist: Path) -> list[Path]:
    """Return files in a platform-independent POSIX relative-path order."""
    return sorted(
        (item for item in dist.rglob("*") if item.is_file()),
        key=lambda item: item.relative_to(dist).as_posix(),
    )


def validate(manifest_path: Path) -> dict[str, object]:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    dist = manifest_path.parent / "dist"
    if not dist.is_dir():
        raise ValueError("packaged frontend/dist is missing")
    files = []
    for item in canonical_dist_files(dist):
        relative = item.relative_to(dist).as_posix()
        files.append({"path": relative, "size": item.stat().st_size, "sha256": sha256(item)})
    expected_files = manifest.get("files")
    if not isinstance(expected_files, list) or files != expected_files:
        raise ValueError("frontend/dist file manifest mismatch")
    package_lock = manifest_path.parent / "package-lock.json"
    if sha256(package_lock) != manifest.get("packageLockSha256"):
        raise ValueError("frontend package-lock SHA256 mismatch")
    aggregate = hashlib.sha256(
        json.dumps(files, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    if aggregate != manifest.get("aggregateDistSha256"):
        raise ValueError("frontend/dist aggregate SHA256 mismatch")
    if not manifest.get("sourceCommit"):
        raise ValueError("frontend manifest has no source commit")
    return {"status": "PASS", "sourceCommit": manifest["sourceCommit"], "files": len(files), "aggregateDistSha256": aggregate}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(validate(args.manifest), sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        raise SystemExit(str(exc))
