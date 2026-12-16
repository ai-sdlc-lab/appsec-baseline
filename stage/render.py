"""Render untrusted strings inert for logs, job summaries and PR comments (SPEC-0001 §1.7, M-14, M-30).

- control characters (incl. CR/LF) become a space, so `::workflow-commands::` can't start a line;
- a leading `::` is removed;
- backticks, markdown link/image syntax and HTML brackets are neutralised;
- `@` gets a zero-width space so no one is mentioned;
- every item is cut to 200 characters.
"""

import re

LIMIT = 200
_CONTROL = re.compile("[\\x00-\\x1f\\x7f\\u2028\\u2029]")


def clean(text, limit: int = LIMIT) -> str:
    s = _CONTROL.sub(" ", str(text))
    s = s.replace("`", "'").replace("<", "‹").replace(">", "›")
    s = s.replace("](", "] (").replace("![", "! [").replace("@", "@\u200b")
    s = re.sub(r"(?i)\b(https?)://", r"\1[:]//", s)
    s = s.lstrip()
    while s.startswith("::"):
        s = s[2:].lstrip()
    if len(s) > limit:
        s = s[: limit - 1] + "…"
    return s


# Failure kinds of verify.py, grouped for the owner (lab-admin #51): pattern, cause, why it fails, what fixes it.
# Our own constant text; only the counts and the raw lines (folded, inert) come from the run.
CAUSES = [
    (
        r"appsec_sha \S+ is not the lock",
        "Reviewed under older security rules",
        "the review was signed with an older appsec-baseline version than this PR's lock",
        "re-run that stage's review on the current rules",
    ),
    (
        r"is open \(the owner decides",
        "High/critical finding still open",
        "only the owner can accept it",
        "decide in the final PR, or send it back to an author",
    ),
    (
        r"too long: \d+ words",
        "Document over its word limit",
        "each template caps its words so later stages stay cheap",
        "the author cuts it to the Handover list",
    ),
    (
        r"missing section:",
        "Document misses a required section",
        "the template requires it",
        "the author adds the section",
    ),
    (
        r"changed after review|was not reviewed|not among the reviewed files|must be listed in produced",
        "File changed or not reviewed",
        "a reviewed file differs from what the reviewer saw",
        "re-run the review for those files",
    ),
    (
        r"missing report|invalid \(|don't match its file name",
        "Review report missing or invalid",
        "a required reviewer's result can't be checked",
        "re-run that reviewer",
    ),
    (
        r"no valid exception",
        "Finding cites a missing exception",
        "the exception isn't in security/exceptions.yml",
        "fix the finding or add the exception",
    ),
    (
        r"lock \S+ is not on appsec-baseline main|verifier runs at",
        "Security rules version mismatch",
        "the lock doesn't match appsec-baseline main",
        "bump appsec-baseline.lock",
    ),
    (
        r"code changes need a change number",
        "Code on a branch without a change number",
        "agents merge into feature branches themselves, so code there must come from a reviewed stage/NNNN-… branch",
        "make the change through /stage, or open the PR into main for the owner to review",
    ),
]


def comment(marker: str, title: str, items: list[str]) -> str:
    """A PR comment body: status line, one table row per cause (count, why, fix), then every raw line, inert and
    folded. Grouping uses the raw text before cleaning; nothing untrusted reaches the table."""
    groups: dict[tuple[str, str, str], int] = {}
    for i in items:
        key = next(
            ((c, w, f) for pat, c, w, f in CAUSES if re.search(pat, str(i))), ("Other", "see the line below", "-")
        )
        groups[key] = groups.get(key, 0) + 1
    n, k = len(items), len(groups)
    head = f"### ❌ {clean(title, 100)}: {n} problem{'s' if n != 1 else ''}, {k} cause{'s' if k != 1 else ''}"
    table = ["| Cause | Count | Why it fails | What fixes it |", "|---|---|---|---|"]
    table += [f"| {c} | {cnt} | {w} | {f} |" for (c, w, f), cnt in sorted(groups.items(), key=lambda x: -x[1])]
    body = "\n".join(f"- {clean(i)}" for i in items)
    return (
        f"{marker}\n{head}\n\n"
        + "\n".join(table)
        + f"\n\n<details><summary>All {n} lines</summary>\n\n```text\n{body}\n```\n\n</details>\n"
    )
