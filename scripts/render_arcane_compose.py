"""Render a compact Arcane recipe using the published, pinned ARC source."""
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
# Pin an immutable public application source commit.
SOURCE_REF = "9695e839d15a398206027d3bdd6c8c2beb047753"
# Production defaults are kept separate from compose.yaml in the development branch.
compose = (BASE / "compose.production.yaml").read_text()
# Keep legacy resource names in this existing recipe to preserve settings volumes.
compose = compose.replace("name: arc\n", "name: arc-test\n", 1).replace("  arc:\n", "  arc-test:\n", 1)
compose = compose.replace("container_name: ARC\n", "container_name: ARC-TEST\n").replace("image: arc:1.16.0", "image: arc-test:1.16.0")
compose = compose.replace("arc-settings", "arc-test-settings").replace("name: ARC-settings", "name: ARC-TEST-settings").replace("name: ARC-network", "name: ARC-TEST-network")
(BASE / "compose.arcane.yaml").write_text(compose)
