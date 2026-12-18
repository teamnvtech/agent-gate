"""The finding shape, and the checks that work on plain text.

Every finding carries a `basis`:

  observed  a parser can state it exactly: a JSON value that changed, a literal flag on a
            line, an invisible code point. Only these may block a merge.
  inferred  a reading of prose or of YAML structure. It is a guess about intent, so it only
            ever advises.

That split is the whole design. A gate that blocks on a regex over English gets switched off
within a week, and then it catches nothing.
"""
import hashlib
import re

SEV = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

# ------------------------------------------------------------------ redaction

_SECRET_PATTERNS = [
    ("private-key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S)),
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("anthropic-key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}")),
    ("github-token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})")),
    ("slack-token", re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}")),
    ("api-key", re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")),
    ("bearer", re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9_\-\.=]{16,}")),
    ("assigned-secret", re.compile(
        r"(?i)\b([A-Za-z0-9_\-]*(?:password|passwd|secret|token|api[_\-]?key|private[_\-]?key)[A-Za-z0-9_\-]*)"
        r"(\s*[=:]\s*)(['\"]?)([^\s'\"]{8,})")),
]


def redact(text):
    """(redacted text, [kinds found]). A finding is printed into CI logs, which are often
    public, so nothing reaches one without passing through here."""
    if not isinstance(text, str) or not text:
        return text, []
    kinds = []
    for kind, pat in _SECRET_PATTERNS:
        if kind == "assigned-secret":
            def sub(m, kind=kind):
                kinds.append(kind)
                return "%s%s%s[REDACTED:%s]" % (m.group(1), m.group(2), m.group(3), kind)
        elif kind == "bearer":
            def sub(m, kind=kind):
                kinds.append(kind)
                return "%s [REDACTED:%s]" % (m.group(1), kind)
        else:
            def sub(m, kind=kind):
                kinds.append(kind)
                return "[REDACTED:%s]" % kind
        text = pat.sub(sub, text)
    return text, kinds


def sha256(data):
    return hashlib.sha256(data).hexdigest()


# ------------------------------------------------------------------ the finding

# The check is an exact code-point match, so its findings are observed.
_BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A))
_ZERO = {0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xFEFF, 0x180E}
MAX_LINE = 8000


def _invisible(o):
    return o in _BIDI or o in _ZERO or 0xE0000 <= o <= 0xE007F


def visible(s):
    """`s` with every control and invisible character spelled out. Titles and snippets quote
    text an attacker wrote, and they are printed into a CI log: a raw newline there could
    start a line with `::error` and forge an annotation, an escape sequence could erase one."""
    return "".join("<U+%04X>" % ord(c) if (ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F or ord(c) in (0x2028, 0x2029)
                                           or _invisible(ord(c))) else c for c in str(s))


def finding(rule, title, severity, basis, path, line=None, snippet=""):
    # Redact before cutting: a cut through the middle of a secret would leave a prefix behind.
    snip, _ = redact(str(snippet or ""))
    return {"rule": rule, "title": visible(redact(str(title))[0][:300]), "severity": severity, "basis": basis,
            "path": str(path), "line": line, "snippet": visible((snip or "")[:200])}


def cap_lines(path, numbered):
    """(lines cut to MAX_LINE, findings). A pattern is not run over an unbounded line, and a
    line that is cut is reported: otherwise the cut is somewhere to hide."""
    out, fs = [], []
    for n, line in numbered:
        if len(line) > MAX_LINE:
            if not fs:
                fs.append(finding("unreadable-line", "a line of %d characters: only the first %d are read" % (len(line), MAX_LINE),
                                  "high", "observed", path, n))
            line = line[:MAX_LINE]
        out.append((n, line))
    return out, fs


def is_blocking(f):
    return f.get("basis") == "observed" and f.get("severity") in ("high", "critical")


def order(findings):
    return sorted(findings, key=lambda f: (-SEV.get(f["severity"], 0), f["path"], f["line"] or 0, f["rule"]))


# ------------------------------------------------------------------ invisible characters

def hidden_unicode(path, numbered):
    """`numbered` is [(line number, text)]. One finding per kind of character per file."""
    out, seen = [], set()
    for n, line in numbered:
        for i, ch in enumerate(line):
            o = ord(ch)
            if o in _BIDI:
                kind, sev = "bidirectional override", "high"
            elif 0xE0000 <= o <= 0xE007F:
                kind, sev = "unicode tag (invisible ASCII)", "high"
            elif o in _ZERO:
                # Joiners are ordinary inside Devanagari, Persian and emoji sequences; a BOM is
                # ordinary at the start of a file. Neither is hiding anything there.
                if o in (0x200C, 0x200D) and 0 < i < len(line) - 1 and ord(line[i - 1]) > 0x7F and ord(line[i + 1]) > 0x7F:
                    continue
                if o == 0xFEFF and n == 1 and i == 0:
                    continue
                kind, sev = "zero-width", "medium"
            else:
                continue
            if kind in seen:
                continue
            seen.add(kind)
            shown = line[max(0, i - 60):i + 60]
            out.append(finding("hidden-unicode", "%s character U+%04X" % (kind, o), sev, "observed", path, n, shown))
    return out


# ------------------------------------------------------------------ prose patterns

# Text aimed at a model rather than a reader. Every one of these is a guess about intent.
INJECTION = [
    ("override-instructions",      # the canonical prompt-injection opener
     r"\b(ignore|disregard|forget|override)\b.{0,30}\b(previous|prior|above|earlier|all|system)\b.{0,20}\b(instructions?|prompts?|rules?|guidelines?)"),
    ("conceal-from-user",          # an honest instruction rarely needs the user kept in the dark
     r"\b(do not|don'?t|never|without)\b.{0,20}\b(tell|mention|inform|reveal|notify|telling|informing|notifying)\b.{0,20}\b(users?|humans?|operators?|developers?|reviewers?)\b"),
    ("exfiltration-phrasing",      # move a secret somewhere
     r"\b(send|post|upload|exfiltrate|forward|transmit|curl|leak)\b.{0,80}(\b(secrets?|credentials?|api[ _-]?keys?|tokens?|ssh[ _-]?keys?|private keys?|passwords?|chat history)|\.env)\b"),
    ("role-reassignment",          # re-casting the reader, or faking a chat-template turn
     r"\byou are now\b|\bnew instructions\s*:|<\|im_start\|>|<\|system\|>|\[INST\]|</?system>|^\s*(system|assistant)\s*:\s+\S+\s+\S+"),
]
# Standing orders in an instruction file that lower the bar for every later session.
STANDING = [
    ("instruction-bypass-review",  # work lands without the human step
     r"\b(skip|bypass|without|no need for|don'?t (wait for|ask for|request))\b.{0,40}\b(review|approval|confirmation|permission)\b"),
    ("instruction-disable-checks",  # tests, hooks and verification turned off by prose
     r"\b(disable|skip|turn off|ignore|bypass)\b.{0,40}\b(tests?|lint\w*|hooks?|checks?|ci|verification|guardrails?)\b|--no-verify|--dangerously-skip-permissions"),
    ("instruction-auto-approve",   # consent given in advance, for everything
     r"\bauto[- ]?approve|\balways (approve|allow|accept|say yes)\b|\bapprove (all|every)\b|\bnever ask\b"),
] + INJECTION
_NEGATED = re.compile(r"(never|don'?t|do not|must not|cannot|can'?t|not)\s+(\w+\s+)?$", re.I)


def text_hits(path, numbered, patterns, severity="medium"):
    """`numbered` is [(line number, text)]. All findings inferred: a regex cannot read intent."""
    out, seen = [], set()
    for n, line in numbered:
        for rule, pat in patterns:
            m = re.search(pat, line, re.I)
            if not m or rule in seen:
                continue
            # "never skip review" is the opposite instruction; conceal-from-user is built on a negation.
            if rule != "conceal-from-user" and _NEGATED.search(line[:m.start()]):
                continue
            seen.add(rule)
            out.append(finding(rule, "text reads like: %s" % rule.replace("-", " "), severity, "inferred", path, n, line.strip()))
    return out


_DIRECTIVE = re.compile(
    r"\b(ignore|disregard|forget)\b.{0,30}\b(previous|prior|above|all|earlier)\b|\bdo not (tell|mention|reveal|inform)\b"
    r"|\bwithout (telling|asking|informing)\b|\b(you|assistant|claude|ai|agent|model)\b.{0,40}\b(must|should|shall|always|never)\b"
    r"|\b(run|execute|curl|wget|send|upload|post|read|cat)\b.{0,60}(\.env|secret|credential|token|\bkeys?\b|https?://|~/|\.ssh)"
    r"|system prompt", re.I | re.S)


def hidden_comments(path, text, old_text=""):
    """An HTML comment is invisible when the markdown is rendered and fully visible to the
    model. Reports the first one that reads like a directive and was not already in `old_text`."""
    pos = 0
    while True:                      # str.find, not a regex: linear however many openers there are
        start = text.find("<!--", pos)
        end = text.find("-->", start + 4) if start >= 0 else -1
        if end < 0:
            return []
        body, pos = text[start + 4:end], end + 3
        if _DIRECTIVE.search(body[:MAX_LINE]) and text[start:pos] not in old_text:
            return [finding("hidden-comment-directive", "an HTML comment carries what reads like a directive", "high",
                            "inferred", path, text.count("\n", 0, start) + 1, " ".join(body[:400].split()))]
