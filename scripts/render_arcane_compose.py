"""Render a compact Arcane recipe using the published, pinned ARC source."""
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
# Pin an immutable public application source commit.
SOURCE_REF = "9695e839d15a398206027d3bdd6c8c2beb047753"
compose = (BASE / "compose.yaml").read_text().replace(
    "    build: .\n",
    "    pull_policy: build\n    build:\n"
    f"      context: https://github.com/SysAdDad/ARC.git#{SOURCE_REF}\n",
)
compose = compose.replace(
    "${ARC_ADMIN_PASSWORD:?Set ARC_ADMIN_PASSWORD in Arcane Environment before deployment}",
    "${ARC_ADMIN_PASSWORD:-}",
)
(BASE / "compose.arcane.yaml").write_text(compose)
