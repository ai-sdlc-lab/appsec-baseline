"""Template structure check (SPEC-0001 §2.5 step 6).

Every `##` heading of the template must appear in the artifact with non-empty content
(HTML comments and blank lines don't count). A template heading with `<placeholder>` matches
any heading with that prefix, e.g. `## Repo: <name>` needs at least one `## Repo: ...`.
The first heading must start with the artifact's ID (`# INT-0001`).
A template comment `<!-- max-words: N -->` caps the artifact at N words, comments excluded (SPEC-A4: document economy).

Usage: structure.py TEMPLATE ARTIFACT
"""

import re
import sys
from pathlib import Path

ID = re.compile(r"^(INT|SPEC|PLAN|DESIGN|TRACE|THREAT)-[0-9]{4}$")
COMMENT = re.compile(r"<!--.*?-->", re.DOTALL)
MAX_WORDS = re.compile(r"<!--\s*max-words:\s*([0-9]+)\s*-->")


def _sections(text: str) -> list[tuple[str, str]]:
    text = COMMENT.sub("", text)
    out, head, body = [], None, []
    for line in text.splitlines():
        if line.startswith("## "):
            if head is not None:
                out.append((head, "\n".join(body)))
            head, body = line[3:].strip(), []
        elif head is not None and not line.startswith("# "):
            body.append(line)
    if head is not None:
        out.append((head, "\n".join(body)))
    return out


def _pattern(heading: str) -> re.Pattern:
    parts = re.split(r"<[^>]+>", heading)
    return re.compile("^" + ".+".join(re.escape(p) for p in parts) + "$")


def check(template: Path, artifact: Path) -> list[str]:
    errs = []
    art_id = artifact.stem
    if not ID.match(art_id):
        return [f"file name is not an artifact ID: {artifact.name}"]
    text = artifact.read_text()
    first = next((ln for ln in text.splitlines() if ln.startswith("# ")), "")
    if not first[2:].startswith(art_id):
        errs.append(f"first heading must start with {art_id}")
    tpl = template.read_text()
    m = MAX_WORDS.search(tpl)
    words = len(COMMENT.sub("", text).split())
    if m and words > int(m.group(1)):
        errs.append(f"too long: {words} words, the limit is {m.group(1)}; cut to what the next stage needs")
    sections = _sections(text)
    for want, _ in _sections(tpl):
        pat = _pattern(want)
        hits = [body for head, body in sections if pat.match(head)]
        if not hits:
            errs.append(f"missing section: {want}")
        elif not any(b.strip() for b in hits):
            errs.append(f"empty section: {want}")
    return errs


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    errs = check(Path(sys.argv[1]), Path(sys.argv[2]))
    for e in errs:
        print(e)
    sys.exit(1 if errs else 0)
