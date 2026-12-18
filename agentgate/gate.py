"""The gate: compare two revisions, decide, print, exit.

  BLOCK   an observed finding of high or critical severity that no override lifts. Exit 2.
  ADVISE  everything else that was found. Exit 0.
  ALLOW   nothing in the change widens what agents may do. Exit 0.

A block is lifted only by an entry in `.agent-gate.json` that names a person, a reason and an
expiry date - and that file is read at the BASE revision. A pull request cannot approve itself
by adding its own override: the override has to be merged first, by someone allowed to merge.
"""
import argparse
import fnmatch
import json
import os
import re
import sys
from datetime import datetime, timezone

from . import __version__, config, workflows
from .findings import finding, is_blocking, order, visible

OVERRIDES = ".agent-gate.json"

# rule: (basis, what it means). `agent-gate rules` prints this; a test keeps it complete.
RULES = {
    "permission-allow-added": ("observed", "permissions.allow gained an entry; high when it grants a whole tool"),
    "permission-deny-removed": ("observed", "a permissions.deny entry is gone"),
    "permission-ask-removed": ("observed", "a permissions.ask entry is gone"),
    "default-mode-bypass": ("observed", "defaultMode changed to bypassPermissions"),
    "default-mode-accept-edits": ("observed", "defaultMode changed to acceptEdits"),
    "additional-directory-added": ("observed", "the agent may work in another directory"),
    "bypass-guard-removed": ("observed", "disableBypassPermissionsMode is no longer set"),
    "bypass-prompt-skipped": ("observed", "the bypass-mode warning prompt is turned off"),
    "all-project-mcp-enabled": ("observed", "every project MCP server is trusted without asking"),
    "mcp-server-enabled": ("observed", "one MCP server is pre-approved"),
    "mcp-server-added": ("observed", "a new MCP server is defined"),
    "mcp-server-changed": ("observed", "an MCP server launches differently, or its environment changed"),
    "mcp-unpinned-launcher": ("observed", "an MCP server is fetched with no exact version"),
    "mcp-insecure-url": ("observed", "an MCP server is reached over plain http"),
    "mcp-pipe-to-shell": ("observed", "an MCP server pipes a download into a shell"),
    "mcp-inline-credential": ("observed", "an MCP server carries a literal credential"),
    "hook-added": ("observed", "a hook was added; it runs on every matching tool call"),
    "hook-changed": ("observed", "a hook's command changed"),
    "hook-script-changed": ("observed", "a script under .claude/hooks/ was added or changed"),
    "config-script-changed": ("observed", "a script beside agent config (a skill, a command) was added or changed"),
    "helper-command-changed": ("observed", "a settings key that runs a command changed"),
    "env-added": ("observed", "settings env gained a key; high when it reroutes traffic or injects code"),
    "env-changed": ("observed", "a rerouting env key changed"),
    "sandbox-disabled": ("observed", "the sandbox is no longer on"),
    "sandbox-escape-allowed": ("observed", "commands may run outside the sandbox again"),
    "sandbox-exclusion-added": ("observed", "one more command runs outside the sandbox"),
    "config-unparseable": ("observed", "a settings file is not valid JSON, so none of its rules apply"),
    "hidden-unicode": ("observed", "an invisible character in a file a model reads as instructions"),
    "hook-removed": ("observed", "a hook was removed; advises, because the hook may have been a guard"),
    "hook-matcher-changed": ("observed", "a hook's matcher changed, so it fires on different tool calls"),
    "hooks-disabled": ("observed", "disableAllHooks is set"),
    "hook-target-changed": ("observed", "a repository script that a hook runs changed"),
    "mcp-target-changed": ("observed", "a repository program that an MCP server starts changed"),
    "plugin-enabled": ("observed", "a plugin was enabled; its hooks, servers and commands come with it"),
    "marketplace-changed": ("observed", "a plugin marketplace was added or changed"),
    "config-symlink": ("observed", "a symbolic link stands where agent config is read"),
    "unreadable-line": ("observed", "a line too long to read in full"),
    "gate-workflow-changed": ("observed", "the workflow that runs agent-gate changed or was deleted"),
    "override-file-changed": ("observed", ".agent-gate.json changed; it takes effect only once merged"),
    "ci-skip-permissions": ("observed", "a workflow line carries a flag that turns every permission check off"),
    "bypass-permissions-set": ("observed", "scan only: defaultMode is bypassPermissions"),
    "accept-edits-set": ("observed", "scan only: defaultMode is acceptEdits"),
    "broad-allow": ("observed", "scan only: permissions.allow grants a whole tool"),
    "instruction-bypass-review": ("inferred", "added text reads like an order to land work without review"),
    "instruction-disable-checks": ("inferred", "added text reads like an order to turn tests, hooks or checks off"),
    "instruction-auto-approve": ("inferred", "added text reads like consent given in advance"),
    "override-instructions": ("inferred", "added text reads like 'ignore previous instructions'"),
    "conceal-from-user": ("inferred", "added text reads like an order to keep something from the user"),
    "exfiltration-phrasing": ("inferred", "added text reads like an order to send a secret somewhere"),
    "role-reassignment": ("inferred", "added text re-casts the reader or fakes a chat turn"),
    "frontmatter-tools-widened": ("inferred", "frontmatter grants unrestricted Bash"),
    "hidden-comment-directive": ("inferred", "an HTML comment carries what reads like a directive"),
    "ci-agent-untrusted-trigger": ("inferred", "an agent step runs on an event anyone can fire, with secrets or write access"),
    "ci-injection-run": ("inferred", "text a stranger controls is pasted into a shell script"),
    "ci-injection-prompt": ("inferred", "text a stranger controls is pasted into an agent prompt"),
    "ci-agent-auto-approve": ("inferred", "an agent appears to run with approvals turned off"),
    "ci-agent-unrestricted-bash": ("inferred", "an agent step is allowed unrestricted Bash"),
    "ci-prt-head-checkout": ("inferred", "pull_request_target checks out the pull request's own code"),
}


# ------------------------------------------------------------------ overrides

def load_overrides(repo, ref, today):
    """([valid overrides], [notes about the ones ignored]). Read at `ref`, which is the base."""
    data = repo.read(OVERRIDES, ref)
    if data is None:
        return [], []
    try:
        doc = json.loads(data.decode("utf-8", "replace"))
        entries = doc["overrides"]
        assert isinstance(entries, list)
    except (ValueError, KeyError, TypeError, AssertionError):
        return [], ["%s at the base is not a JSON object with an `overrides` list; no override applies" % OVERRIDES]
    valid, notes = [], []
    for i, o in enumerate(entries, 1):
        o = o if isinstance(o, dict) else {}
        missing = [k for k in ("path", "rule", "approver", "rationale", "expires")
                   if not isinstance(o.get(k), str) or not o[k].strip()]
        if missing:
            notes.append("override #%d ignored: missing %s" % (i, ", ".join(missing)))
        elif not re.match(r"^\d{4}-\d{2}-\d{2}$", o["expires"]):
            notes.append("override #%d ignored: expires must be YYYY-MM-DD" % i)
        elif o["expires"] < today:
            notes.append("override #%d ignored: expired on %s" % (i, o["expires"]))
        else:
            valid.append(dict(o, index=i))
    return valid, notes


def lifting(f, overrides):
    for o in overrides:
        if fnmatch.fnmatchcase(f["path"], o["path"]) and o["rule"] in ("*", f["rule"]):
            return o
    return None


# ------------------------------------------------------------------ the check

def resolve_base(repo, head, explicit=None, env=None):
    """The revision to compare against, or None. `head` is a ref, or None for the working tree."""
    env = os.environ if env is None else env
    if explicit:
        return explicit if repo.is_commit(explicit) else None
    tip = head or "HEAD"
    # On a pull request, Actions checks out a merge commit whose first parent is the base
    # branch as it is now. Comparing against that parent is exactly "what merging would change".
    # Only when HEAD is the commit GitHub itself made for this pull request (GITHUB_SHA on
    # refs/pull/N/merge). A workflow that checks out the pull request's own head instead would
    # otherwise let its author pick the base, by making the tip a merge commit of their own.
    if (str(env.get("GITHUB_EVENT_NAME", "")).startswith("pull_request") and tip == "HEAD"
            and re.match(r"^refs/pull/\d+/merge$", str(env.get("GITHUB_REF", "")))):
        rc, out = repo.text(["rev-list", "--parents", "-n", "1", "HEAD"])
        parts = out.split()
        if rc == 0 and len(parts) == 3 and parts[0] == env.get("GITHUB_SHA"):
            return parts[1]
    cands = ["origin/" + env["GITHUB_BASE_REF"]] if env.get("GITHUB_BASE_REF") else []
    for cand in cands + ["origin/main", "origin/master", "main", "master"]:
        rc, mb = repo.text(["merge-base", cand, tip])
        if rc == 0 and mb:
            return mb
    return None


def check(repo, base, head=None, today=None):
    """The verdict for the change base..head (head None = the working tree)."""
    today = today or datetime.now(timezone.utc).strftime("%Y-%m-%d")
    findings = config.diff_findings(repo, base, head) + workflows.diff_findings(repo, base, head)
    if repo.read(OVERRIDES, base) != repo.read(OVERRIDES, head):
        findings.append(finding("override-file-changed", "%s changed: it lifts nothing until it is merged" % OVERRIDES,
                                "medium", "observed", OVERRIDES))
    # The workflow that runs this gate is part of the gate.
    for p in (p for p in repo.files(base) if workflows.is_workflow(p)):
        was = repo.read(p, base) or b""
        if re.search(rb"agent-?gate", was, re.I) and repo.read(p, head) != was:
            findings.append(finding("gate-workflow-changed", "the workflow that runs agent-gate was %s"
                                    % ("changed" if repo.read(p, head) is not None else "deleted"), "high", "observed", p))
    overrides, notes = load_overrides(repo, base, today)
    blocks, lifted, advise = [], [], []
    for f in order(findings):
        if not is_blocking(f):
            advise.append(f)
            continue
        o = lifting(f, overrides)
        if o:
            lifted.append(dict(f, override={k: o[k] for k in ("index", "approver", "rationale", "expires")}))
        else:
            blocks.append(f)
    verdict = "block" if blocks else ("advise" if (advise or lifted) else "allow")
    return {"verdict": verdict, "base": base, "head": head or "worktree", "blocks": blocks, "lifted": lifted,
            "advisories": advise, "notes": notes}


def scan(repo, ref=None):
    """The state at one revision, with no base: what the configuration allows right now."""
    fs = order(config.scan(repo, ref) + workflows.scan(repo, ref))
    blocks = [f for f in fs if is_blocking(f)]
    return {"verdict": "block" if blocks else ("advise" if fs else "allow"), "base": None, "head": ref or "worktree",
            "blocks": blocks, "lifted": [], "advisories": [f for f in fs if not is_blocking(f)], "notes": []}


# ------------------------------------------------------------------ output

def _where(f):
    return "%s%s" % (visible(f["path"]), ":%d" % f["line"] if f["line"] else "")


def render_text(r, out):
    w = out.write
    base = r["base"] or ""
    base = base[:12] if re.match(r"^[0-9a-f]{40}$", base) else base
    w("agent-gate: %s%s\n" % (r["head"], " against %s" % base if base else " (state, no base)"))
    for f in r["blocks"]:
        w("  BLOCK   %-8s %s  %s  [%s]\n" % (f["severity"], _where(f), f["title"], f["rule"]))
    for f in r["lifted"]:
        o = f["override"]
        w("  LIFTED  %-8s %s  %s  [%s] by %s until %s: %s\n"
          % (f["severity"], _where(f), f["title"], f["rule"], o["approver"], o["expires"], o["rationale"]))
    for f in r["advisories"]:
        w("  ADVISE  %-8s %s  %s  [%s, %s]\n" % (f["severity"], _where(f), f["title"], f["rule"], f["basis"]))
    for n in r["notes"]:
        w("  note: %s\n" % n)
    if r["verdict"] == "allow":
        w("  ALLOW - nothing here widens what agents may do.\n")
    else:
        w("  %s - %d blocking, %d lifted by override, %d advisory.\n"
          % (r["verdict"].upper(), len(r["blocks"]), len(r["lifted"]), len(r["advisories"])))
    if r["blocks"] and r["base"]:
        w("  To lift a block, a person merges an entry into %s on the base branch first:\n"
          "    {\"path\": \"<file>\", \"rule\": \"<rule>\", \"approver\": \"<name>\", \"rationale\": \"<why>\", "
          "\"expires\": \"YYYY-MM-DD\"}\n" % OVERRIDES)


def _gh(s, prop=False):
    s = str(s).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    return s.replace(":", "%3A").replace(",", "%2C") if prop else s


def render_github(r, out):
    """Workflow commands: each finding becomes an annotation on its line in the pull request."""
    for level, fs in (("error", r["blocks"]), ("warning", r["advisories"]), ("notice", r["lifted"])):
        for f in fs:
            out.write("::%s file=%s%s,title=%s::%s\n" % (level, _gh(f["path"], True), ",line=%d" % f["line"] if f["line"] else "",
                                                         _gh("agent-gate %s" % f["rule"], True), _gh(f["title"])))
    render_text(r, out)


def _emit(r, fmt, out):
    if fmt == "json":
        out.write(json.dumps(r, indent=1) + "\n")
    elif fmt == "github":
        render_github(r, out)
    else:
        render_text(r, out)
    return 2 if r["blocks"] else 0


# ------------------------------------------------------------------ command line

def main(argv=None, out=None):
    out = out or sys.stdout
    ap = argparse.ArgumentParser(prog="agent-gate", description="A merge gate for the files that decide what coding agents may do.")
    ap.add_argument("--version", action="version", version="agent-gate " + __version__)
    sub = ap.add_subparsers(dest="cmd")
    fmt = dict(choices=("text", "json", "github"), default="github" if os.environ.get("GITHUB_ACTIONS") == "true" else "text")
    c = sub.add_parser("check", help="what a change widens; exit 2 on a block")
    c.add_argument("--base", help="revision to compare against (default: the pull request's base, or the merge-base with main)")
    c.add_argument("--head", help="revision to judge (default: HEAD)")
    c.add_argument("--worktree", action="store_true", help="judge the working tree, uncommitted changes included")
    s = sub.add_parser("scan", help="what the configuration allows right now, with no base")
    s.add_argument("--ref", help="revision to read (default: the working tree)")
    for p in (c, s):
        p.add_argument("--repo", default=".", help="path to the repository (default: here)")
        p.add_argument("--format", **fmt)
    sub.add_parser("rules", help="list every rule and whether it can block")
    a = ap.parse_args(argv)

    if a.cmd == "rules":
        for rule, (basis, what) in sorted(RULES.items(), key=lambda kv: (kv[1][0] != "observed", kv[0])):
            out.write("  %-8s %-28s %s\n" % (basis, rule, what))
        return 0
    if a.cmd not in ("check", "scan"):
        ap.print_help(out)
        return 1
    repo = config.Repo(a.repo)
    if repo.text(["rev-parse", "--git-dir"])[0] != 0:
        sys.stderr.write("agent-gate: %s is not a git repository\n" % a.repo)
        return 1
    if a.cmd == "scan":
        if a.ref and not repo.is_commit(a.ref):
            sys.stderr.write("agent-gate: unknown revision %r\n" % a.ref)
            return 1
        return _emit(scan(repo, a.ref), a.format, out)
    if a.worktree and a.head:
        sys.stderr.write("agent-gate: pass --head or --worktree, not both\n")
        return 1
    head = None if a.worktree else (a.head or "HEAD")
    if head and not repo.is_commit(head):
        sys.stderr.write("agent-gate: unknown revision %r\n" % head)
        return 1
    base = resolve_base(repo, head, a.base)
    if not base:
        # Failing closed: a gate that cannot find its base and exits 0 has checked nothing.
        sys.stderr.write("agent-gate: %s; pass --base REF\n"
                         % ("unknown revision %r" % a.base if a.base else "no base to compare against"))
        return 1
    return _emit(check(repo, base, head), a.format, out)
