"""CI workflows where an agent can be steered by a stranger.

An agent step in a workflow that fires on an issue, a comment or a fork's pull request reads
text written by anyone on the internet, and often does so holding the repository's secrets and
a write token. The attacker does not need a vulnerability; they need to write a comment.

There is no YAML parser in the standard library, so this reads workflows line by line. That is
enough to see keys, block scalars and `${{ }}` expressions, and not enough to be sure of
structure - anchors, flow mappings and odd indentation will fool it. So everything here is
`inferred`, with one exception: a literal flag on a line that is not a comment is a fact about
that line whatever the structure around it, and is reported `observed`.
"""
import re

from .findings import cap_lines, finding

RISKY = ("pull_request_target", "issue_comment", "issues", "discussion", "discussion_comment", "workflow_run")
_WORKFLOW = re.compile(r"^\.github/workflows/[^/]+\.ya?ml$")
_KEY = re.compile(r"^(\s*)(-\s+)?([A-Za-z_][\w.-]*|\"[^\"]+\"|'[^']+')\s*:(?:\s+(.*))?$")
_BLOCK = re.compile(r"^[|>][+-]?\d*\s*(#.*)?$")
_AGENT_USES = re.compile(r"claude|anthropics/|openai|copilot|cursor|aider|gemini", re.I)
_AGENT_RUN = re.compile(r"(?:^|[\s;&|(=])(?:npx\s+(?:-y\s+|--yes\s+)?(?:@[\w.-]+/)?)?(claude|codex|aider|gemini)(?:-code|-cli)?(?=\s|$)")
# Fields whose content is written by whoever opened the issue, the comment or the pull request.
_TAINTED = re.compile(r"\$\{\{[^}]{0,400}github\.(?:event\.(?:issue\.(?:body|title)|comment\.body|review\.body|"
                      r"pull_request\.(?:title|body|head\.ref|head\.label)|discussion\.(?:title|body)|"
                      r"head_commit\.message)|head_ref)[^}]{0,400}\}\}")
_PROMPT_KEY = re.compile(r"prompt|instruction|message|query|task|claude_args|^args$|^input$", re.I)
_TOOLS_KEY = re.compile(r"allowed[_-]?tools", re.I)
_OPEN_BASH = re.compile(r"\bBash\b(?!\s*\()|Bash\(\s*\*")
_SKIP_FLAGS = ("--dangerously-skip-permissions", "--dangerously-bypass-approvals-and-sandbox")
_AUTO_FLAGS = re.compile(r"(?:^|\s)(--yolo|--full-auto|--yes-always)(?=\s|$)")
_HEAD_REF = re.compile(r"github\.event\.pull_request\.head\.(sha|ref)|github\.head_ref|refs/pull/")


def _lines(text):
    """[(line number, key, value, indent, own)]. `key` is the key on the line, or the key whose
    value the line continues (a block scalar, a list under it); `own` says which."""
    out, block, last = [], None, None
    for n, raw in enumerate(text.splitlines(), 1):
        ind = len(raw) - len(raw.lstrip())
        if block:
            if not raw.strip() or ind > block[1]:
                # In a script a leading # is a comment; in a prompt it is a heading, and kept.
                if not (block[0] == "run" and raw.strip().startswith("#")):
                    out.append((n, block[0], raw.strip(), ind, False))
                continue
            block = None
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        m = _KEY.match(raw)
        if not m:
            out.append((n, last, s, ind, False))
            continue
        ind = len(m.group(1)) + len(m.group(2) or "")
        key, val = m.group(3).strip("\"'"), (m.group(4) or "").strip()
        last = key
        if _BLOCK.match(val):
            block = (key, ind)
            continue
        out.append((n, key, val, ind, True))
    return out


def _triggers(L):
    for i, (n, key, val, ind, own) in enumerate(L):
        if not (own and key == "on" and ind == 0):
            continue
        if val:
            return {w: n for w in re.findall(r"[a-z_]+", val.split(" #")[0])}
        sub = []
        for x in L[i + 1:]:
            if x[3] == 0 and x[4]:
                break
            sub.append(x)
        depth = min([x[3] for x in sub] or [0])
        return {(x[1] if x[4] else x[2].lstrip("- ").strip()): x[0] for x in sub if x[3] == depth}
    return {}


def scan_workflow(path, text):
    """Findings for one workflow file. Pure: no ledger, no git."""
    capped, out = cap_lines(path, list(enumerate(text.splitlines(), 1)))
    L = _lines("\n".join(line for _, line in capped))
    trig = _triggers(L)
    risky = sorted(set(trig) & set(RISKY))
    agents = [(n, val) for n, key, val, _, own in L
              if (key == "uses" and own and _AGENT_USES.search(val)) or (key == "run" and _AGENT_RUN.search(val))]
    secrets = any(re.search(r"\$\{\{[^}]{0,400}\bsecrets\.", val) or (key == "secrets" and own) for _, key, val, _, own in L)
    has_block = any(key == "permissions" and own for _, key, _, _, own in L)
    write = any(own and (val == "write" or (key == "permissions" and val == "write-all")) for _, key, val, _, own in L)

    if risky and agents and (secrets or write or not has_block):
        why = [w for w, on in (("repository secrets", secrets), ("a write permission", write),
                               ("no permissions block, so the token keeps its default scope", not has_block)) if on]
        out.append(finding("ci-agent-untrusted-trigger",
                           "an agent step runs on %s, which anyone can fire, with %s" % (", ".join(risky), " and ".join(why)),
                           "high", "inferred", path, agents[0][0], agents[0][1]))
    for n, key, val, _, own in L:
        if _TAINTED.search(val):
            if key == "run":
                out.append(finding("ci-injection-run", "text the author of an issue or pull request controls is pasted into a shell script",
                                   "high", "inferred", path, n, val))
            elif key and _PROMPT_KEY.search(key):
                out.append(finding("ci-injection-prompt", "text the author of an issue or pull request controls is pasted into an agent prompt",
                                   "high", "inferred", path, n, val))
        # Exact-string fact about a line that is not a comment: the flag is on it. This is
        # the one observed rule in this module.
        for f in _SKIP_FLAGS:
            if f in val and not val.startswith("#"):
                out.append(finding("ci-skip-permissions", "line contains %s: the agent runs with every permission check off" % f,
                                   "high", "observed", path, n, val))
        if _AUTO_FLAGS.search(val):
            out.append(finding("ci-agent-auto-approve", "an agent appears to run with approvals turned off (%s)"
                               % _AUTO_FLAGS.search(val).group(1), "medium", "inferred", path, n, val))
        tools = val if key and _TOOLS_KEY.search(key) else (re.split(r"--allowed-?[tT]ools", val, 1) + [""])[1]
        if tools and _OPEN_BASH.search(tools):
            out.append(finding("ci-agent-unrestricted-bash", "an agent step is allowed unrestricted Bash", "high", "inferred", path, n, val))
        if "pull_request_target" in trig and key == "ref" and own and _HEAD_REF.search(val):
            out.append(finding("ci-prt-head-checkout", "pull_request_target checks out the pull request's own code, "
                               "which then runs with the base repository's token", "high", "inferred", path, n, val))
    return out


def is_workflow(path):
    return bool(_WORKFLOW.match(path))


def scan_by_file(repo, ref=None):
    """{path: [findings]} for every workflow at ref (None = working tree)."""
    out = {}
    for p in repo.files(ref):
        data = repo.read(p, ref) if is_workflow(p) else None
        if data is not None:
            out[p] = scan_workflow(p, data.decode("utf-8", "replace"))
    return out


def scan(repo, ref=None):
    """Findings across .github/workflows/*.yml|yaml at ref (None = working tree)."""
    return [f for fs in scan_by_file(repo, ref).values() for f in fs]


def diff_findings(repo, base_ref, head_ref=None):
    """Findings in workflows this change touched that were not already there at the base.
    A finding is matched on its rule and the text of its line, not its line number, so moving
    a step does not make an old problem look new."""
    out = []
    for p in sorted(p for p in set(repo.files(base_ref)) | set(repo.files(head_ref)) if is_workflow(p)):
        bb, hb = repo.read(p, base_ref), repo.read(p, head_ref)
        if bb == hb or hb is None:
            continue
        old = [(f["rule"], f["snippet"]) for f in scan_workflow(p, (bb or b"").decode("utf-8", "replace"))]
        for f in scan_workflow(p, hb.decode("utf-8", "replace")):
            key = (f["rule"], f["snippet"])
            if key in old:
                old.remove(key)
            else:
                out.append(f)
    return out

