"""Keep Arcane and production recipes aligned; sync the complete source tree."""
from pathlib import Path
BASE = Path(__file__).resolve().parents[1]
(BASE / "compose.arcane.yaml").write_text((BASE / "compose.production.yaml").read_text())
