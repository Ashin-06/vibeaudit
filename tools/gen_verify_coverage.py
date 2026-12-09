"""Write docs/VERIFY_COVERAGE.md, the rule-to-probe matrix of `vibeaudit verify`, from src/vibeaudit/verify.py.

    python tools/gen_verify_coverage.py           # rewrite docs/VERIFY_COVERAGE.md
    python tools/gen_verify_coverage.py --check   # exit 1 if it is out of date (used by the tests)
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from vibeaudit.verify import coverage_markdown  # noqa: E402

TARGET = ROOT / "docs" / "VERIFY_COVERAGE.md"

if __name__ == "__main__":
    text = coverage_markdown()
    if "--check" in sys.argv:
        current = TARGET.read_text(encoding="utf-8") if TARGET.exists() else ""
        if current != text:
            print(f"{TARGET.relative_to(ROOT)} is out of date: run python tools/gen_verify_coverage.py", file=sys.stderr)
            sys.exit(1)
    else:
        TARGET.write_text(text, encoding="utf-8", newline="\n")
