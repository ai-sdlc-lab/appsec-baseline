"""Selected requirements for one change (SPEC-A4): agents read only what applies.

Usage: select_reqs.py REQUIREMENTS INT OUT
Reads the triggers from the INT's `## Triggers` section (codes from the requirements' trigger table, e.g.
`INPUT, ENDPOINT, SECRET`) and writes OUT with the conventions, the trigger table and only the requirements
whose "Applies when" line names one of them. No triggers found: OUT gets every requirement (fail safe).
"""

import re
import sys
from pathlib import Path

CODE = re.compile(r"`([A-Z]+)`")


def triggers(intent: str) -> set[str]:
    m = re.search(r"^## Triggers\s*$(.*?)(?=^## |\Z)", intent, re.MULTILINE | re.DOTALL)
    return set(re.findall(r"\b[A-Z]{2,}\b", re.sub(r"<!--.*?-->", "", m.group(1), flags=re.DOTALL))) if m else set()


def select(reqs: str, want: set[str]) -> str:
    head, *blocks = re.split(r"(?=^### SR-[0-9]{3})", reqs, flags=re.MULTILINE)
    head = re.split(r"^## A\. ", head, maxsplit=1, flags=re.MULTILINE)[0]
    keep = []
    for b in blocks:
        b = re.split(r"^## ", b, maxsplit=1, flags=re.MULTILINE)[0]  # drop the next section's heading
        line = next((ln for ln in b.splitlines() if ln.startswith("- Applies when")), "")
        if not want or set(CODE.findall(line)) & want:
            keep.append(b.rstrip() + "\n")
    note = (
        f"Selected for triggers: {', '.join(sorted(want))}\n\n" if want else "No triggers found: all requirements.\n\n"
    )
    return head.rstrip() + "\n\n" + note + "\n".join(keep)


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    out = select(Path(sys.argv[1]).read_text(), triggers(Path(sys.argv[2]).read_text()))
    Path(sys.argv[3]).write_text(out)
    print(len(out.split()), "words")
