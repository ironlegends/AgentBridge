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
    nodes = {n["id"]: n for n in metadata["resolve"]["nodes"]}
    if not {GATEWAY, MISSIONS} <= members.keys():
        raise ValueError("expected gateway and missions in the root workspace")
    # Cargo's edge name can be an alias. Only the package ID identifies its target.
    direct = {names[d["pkg"]] for d in nodes[members[GATEWAY]]["deps"]}
    if MISSIONS in direct:
        raise ValueError(f"{GATEWAY} must not depend directly on {MISSIONS}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--repo", type=Path, default=Path(__file__).resolve().parents[2]
    )
    repo = parser.parse_args().repo
    try:
        graph = subprocess.check_output(
            [
                "cargo",
                "metadata",
                "--format-version=1",
                "--locked",
                "--offline",
                "--all-features",
                "--manifest-path",
                "Cargo.toml",
            ],
            cwd=repo,
            timeout=60,
        )
        check_gateway(json.loads(graph))
    except (
        OSError,
        subprocess.SubprocessError,
        ValueError,
        KeyError,
        TypeError,
    ) as exc:
        raise SystemExit(f"Gateway boundary check failed: {exc}") from None
    print(f"OK: {GATEWAY} has no direct dependency on {MISSIONS}")
