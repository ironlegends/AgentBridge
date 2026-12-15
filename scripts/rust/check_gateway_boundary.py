#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Keep mission handlers out of the stateless MCP gateway."""

import argparse
import json
import subprocess
from pathlib import Path

GATEWAY = "agent-bridge-gateway"
MISSIONS = "agent-bridge-missions"


def check_gateway(metadata: dict) -> None:
    names = {p["id"]: p["name"] for p in metadata["packages"]}
    members = {names[i]: i for i in metadata["workspace_members"]}
    if not {GATEWAY, MISSIONS} <= members.keys():
        raise ValueError("expected gateway and missions in the root workspace")
    deps = {n["id"]: n["deps"] for n in metadata["resolve"]["nodes"]}
    # Cargo's edge name can be an alias; resolve the package ID.
    if any(names[edge["pkg"]] == MISSIONS for edge in deps[members[GATEWAY]]):
        raise ValueError(f"{GATEWAY} must not depend directly on {MISSIONS}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    root = Path(__file__).resolve().parents[2]
    parser.add_argument("--repo", type=Path, default=root)
    repo = parser.parse_args().repo
    flags = ("--format-version=1", "--locked", "--offline", "--all-features")
    cmd = ("cargo", "metadata", "--manifest-path", "Cargo.toml", *flags)
    try:
        graph = subprocess.check_output(cmd, cwd=repo, timeout=60)
        check_gateway(json.loads(graph))
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError) as e:
        raise SystemExit(f"Gateway boundary check failed: {e}") from None
    print(f"OK: {GATEWAY} has no direct dependency on {MISSIONS}")
