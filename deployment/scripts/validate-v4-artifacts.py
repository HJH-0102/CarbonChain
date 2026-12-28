"""Fail-closed validation for packaged V4 deployment artifacts."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from v4_artifacts import V4ArtifactError, validate_v4_artifacts


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--artifact-dir", type=Path, default=Path("contracts/build/v4"))
    parser.add_argument("--source", type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(validate_v4_artifacts(args.artifact_dir, args.source), sort_keys=True))
    except V4ArtifactError as exc:
        raise SystemExit(str(exc)) from exc


if __name__ == "__main__":
    main()
