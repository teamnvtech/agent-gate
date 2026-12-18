"""Agent configuration: the files that decide what an agent may do.

A settings file is a permission grant written as JSON. One added line in `permissions.allow`,
one new hook, one MCP server, and the next session runs with more power than anyone reviewed -
and the change looks like any other diff. So this module reads those files as what they are:
it parses the JSON at two revisions and compares exact values (`observed`), and for the prose
files (CLAUDE.md and friends) it flags added lines that read like a standing order to skip
review (`inferred`, because that is a guess about intent and may never block on its own).

It also holds the way every scanner here reads a repository: at a ref, as bytes, never
following a symlink out of the tree.
"""
import json
import os
import pathlib
import re
import subprocess

from .findings import (STANDING, finding, hidden_comments, hidden_unicode, redact, sha256, text_hits)

MAX_TEXT = 2 * 1024 * 1024


# ------------------------------------------------------------------ reading a repository

class Repo:
    def __init__(self, root="."):
        self.root = pathlib.Path(root).resolve()

    def git(self, args):
        """(return code, stdout bytes). Bytes, because a config file is hashed as it is stored."""
        r = subprocess.run(["git"] + list(args), cwd=str(self.root), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        return r.returncode, r.stdout

    def text(self, args):
        rc, out = self.git(args)
        return rc, out.decode("utf-8", "replace").strip()

    def is_commit(self, ref):
        return self.git(["rev-parse", "--verify", "-q", ref + "^{commit}"])[0] == 0

    def files(self, ref=None):
        """Repo-relative paths at a ref, or in the working tree (tracked plus untracked-not-ignored:
        a file an agent just dropped is exactly the one worth seeing)."""
        if ref:
            rc, out = self.git(["ls-tree", "-r", "--name-only", "-z", ref])
            return sorted(p for p in out.decode("utf-8", "replace").split("\0") if p) if rc == 0 else []
        rc, out = self.git(["ls-files", "-co", "--exclude-standard", "-z"])
        if rc == 0:
            return sorted({p for p in out.decode("utf-8", "replace").split("\0") if p and self._inside(p)})
        found = []
        for d, dirs, names in os.walk(str(self.root)):
            dirs[:] = [x for x in dirs if x not in (".git", "node_modules")]
            found += [os.path.relpath(os.path.join(d, n), str(self.root)).replace(os.sep, "/") for n in names]
        return sorted(p for p in found if self._inside(p))

    def _inside(self, path):
        # A symlink in the repo can point at ~/.ssh; a scanner that follows it reads and hashes
        # what it was never asked to look at.
        p = self.root / path
        return p.is_file() and not p.is_symlink()

    def read(self, path, ref=None):
        """File content as bytes, or None."""
        if ref:
            rc, out = self.git(["show", "%s:%s" % (ref, path)])
            return out if rc == 0 else None
        if not self._inside(path):
            return None
        try:
            return (self.root / path).read_bytes()
        except OSError:
            return None

    def read_text(self, path, ref=None):
        data = self.read(path, ref)
        if data is None or len(data) > MAX_TEXT or b"\0" in data[:4096]:
            return None
        return data.decode("utf-8", "replace")


# ------------------------------------------------------------------ which files

_NAMES = {"CLAUDE.md", "CLAUDE.local.md", "AGENTS.md", "GEMINI.md", ".cursorrules", ".windsurfrules", ".clinerules",
          ".mcp.json"}
_TAILS = (".claude/settings.json", ".claude/settings.local.json", "hooks/hooks.json", ".claude-plugin/plugin.json",
          ".cursor/mcp.json", ".vscode/mcp.json", ".gemini/settings.json", ".github/copilot-instructions.md")
_DIRS = (".claude/agents/", ".claude/commands/", ".claude/skills/", ".claude/hooks/", ".cursor/rules/",
         ".github/instructions/")
_PROSE_NAMES = (".cursorrules", ".windsurfrules", ".clinerules")


def is_config(path):
    p = str(path).replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    p = "/" + p
    return (p.rsplit("/", 1)[-1] in _NAMES or any(p.endswith("/" + t) for t in _TAILS)
            or any("/" + d in p for d in _DIRS))


def list_configs(repo, ref=None):
    return [p for p in repo.files(ref) if is_config(p)]


def _is_prose(path):
    ext = os.path.splitext(path)[1].lower()
    return ext in (".md", ".mdc", ".markdown", ".txt") or path.rsplit("/", 1)[-1] in _PROSE_NAMES


# ------------------------------------------------------------------ JSON settings

def _dict(v):
    return v if isinstance(v, dict) else {}


def _new(old, cur):
    old = [x for x in old if isinstance(x, str)] if isinstance(old, list) else []
    return [x for x in (cur if isinstance(cur, list) else []) if isinstance(x, str) and x not in old]


def _line(text, needle):
    if needle:
        for n, line in enumerate((text or "").split("\n"), 1):
            if needle in line or json.dumps(needle)[1:-1] in line:
                return n
    return None


_SHELLISH = re.compile(r"^(sudo|sh|bash|zsh|eval|curl|wget|python3?|node|rm|ssh)\b.*\*")


def broad(entry):
    """An allow rule that grants a whole tool: bare `Bash`, `Bash(*)`, a wildcard tool name, or
    a wildcard behind a shell, an interpreter or a downloader - each runs anything."""
    m = re.match(r"^([^()]+?)\s*(?:\((.*)\))?$", entry.strip(), re.S)
    if not m:
        return "*" in entry
    tool, spec = m.group(1).strip(), m.group(2)
    if "*" in tool:
        return True
    if tool != "Bash":
        return False
    spec = (spec or "").strip()
    return spec in ("", "*", ":*", "**") or spec.startswith("*") or bool(_SHELLISH.match(spec))


def hook_commands(hooks):
    """{(event, command)} from a hooks object, whatever its nesting."""
    out = set()

    def walk(ev, v):
        if isinstance(v, dict):
            for k in ("command", "url", "prompt"):
                if isinstance(v.get(k), str):
                    out.add((ev, v[k]))
            for x in v.values():
                walk(ev, x)
        elif isinstance(v, list):
            for x in v:
                walk(ev, x)
    if isinstance(hooks, dict):
        for ev, v in hooks.items():
            walk(ev, v)
    elif isinstance(hooks, str):
        out.add(("*", hooks))            # plugin.json may point at a hooks file by path
    return out


def _servers(o, path):
    # VS Code keeps its servers under `servers`; everyone else uses `mcpServers`.
    v = o.get("servers") if path.endswith(".vscode/mcp.json") and "mcpServers" not in o else o.get("mcpServers")
    return v if isinstance(v, dict) else ({"(file)": v} if isinstance(v, str) else {})


def _launch(s):
    return {k: s.get(k) for k in ("command", "args", "url")} if isinstance(s, dict) else s


def _server_text(s):
    if not isinstance(s, dict):
        return str(s)
    return s.get("url") or " ".join([str(s.get("command", ""))] + [str(a) for a in (s.get("args") or [])])


_PIPE_SH = re.compile(r"\b(curl|wget)\b[^|;&\n]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b|\b(ba|z)?sh\s+-c\s+[\"']?\$\((curl|wget)\b"
                      r"|\b(ba|z)?sh\s+<\(\s*(curl|wget)\b|\beval\s+[\"']?\$\((curl|wget)\b")
_VERSIONED = re.compile(r"(@|==)\d+(\.\d+){1,3}[-+.\w]*$")
_PLACEHOLDER = re.compile(r"\$\{[^}]*\}|\$[A-Za-z_]\w*")
_LOCAL = re.compile(r"^http://(localhost|127\.\d+\.\d+\.\d+|\[::1\]|0\.0\.0\.0|host\.docker\.internal)([:/]|$)", re.I)


def unversioned(argv):
    """The package a launcher will fetch, if it names no exact version; else None."""
    if not argv:
        return None
    tool, rest = os.path.basename(str(argv[0])), [str(a) for a in argv[1:]]
    if tool in ("pipx", "uv", "pnpm", "yarn", "npm"):
        want = {"pipx": ["run"], "uv": ["tool", "run"], "pnpm": ["dlx"], "yarn": ["dlx"], "npm": ["exec"]}[tool]
        if [a for a in rest if not a.startswith("-")][:len(want)] != want:
            return None
        for w in want:
            rest.remove(w)
    elif tool not in ("npx", "bunx", "uvx"):
        return None
    pkg = None
    for i, a in enumerate(rest):
        if a in ("--from", "--spec", "-p", "--package", "--with") and i + 1 < len(rest):
            pkg = rest[i + 1]
            break
        if a.startswith(("--from=", "--spec=", "--package=")):
            pkg = a.split("=", 1)[1]
            break
        if not a.startswith("-"):
            pkg = a
            break
    return pkg if pkg and not _VERSIONED.search(pkg) else None


def mcp_risks(path, name, cfg, text=""):
    """What is wrong with one MCP server definition, whatever it replaced."""
    out = []
    if not isinstance(cfg, dict):
        return out
    n = _line(text, name)
    argv = [cfg.get("command")] + list(cfg.get("args") or []) if cfg.get("command") else []
    line = " ".join(str(a) for a in argv)
    pkg = unversioned(argv)
    if pkg:
        out.append(finding("mcp-unpinned-launcher", "MCP server %s runs %s at whatever version is published today" % (name, pkg),
                           "medium", "observed", path, n, line))
    url = str(cfg.get("url") or "")
    if url.lower().startswith("http://") and not _LOCAL.match(url):
        out.append(finding("mcp-insecure-url", "MCP server %s is reached over plain http" % name, "high", "observed", path, n, url))
    if _PIPE_SH.search(line):
        out.append(finding("mcp-pipe-to-shell", "MCP server %s pipes a download into a shell" % name, "high", "observed",
                           path, n, line))
    # A ${VAR} reference is the right way to pass a secret; only a literal value is a finding.
    places = []
    for key, sep in (("env", "="), ("headers", ": ")):
        if isinstance(cfg.get(key), dict):
            places += [("%s.%s" % (key, k), "%s%s%s" % (k, sep, v)) for k, v in sorted(cfg[key].items())]
    places += [("args", line), ("url", url)]
    for where, value in places:
        _, kinds = redact(_PLACEHOLDER.sub("", value))
        if kinds:
            # The name of the place and the kind of secret; never the value.
            out.append(finding("mcp-inline-credential", "MCP server %s carries a credential inline in %s (%s)"
                               % (name, where, ", ".join(sorted(set(kinds)))), "high", "observed", path, n, where))
            break
    return out


# Environment keys that reroute traffic or inject code into every process the agent starts.
_REROUTE = re.compile(r"^(ANTHROPIC_(BASE_URL|AUTH_TOKEN|API_KEY)|HTTPS?_PROXY|ALL_PROXY|NODE_OPTIONS|NODE_EXTRA_CA_CERTS|"
                      r"LD_PRELOAD|DYLD_\w+|PATH|PYTHONPATH|CLAUDE_CODE_USE_\w+)$", re.I)
_HELPERS = ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper")
_MODES = {"bypassPermissions": ("default-mode-bypass", "critical"), "acceptEdits": ("default-mode-accept-edits", "medium")}


def _json_diff(path, b, h, text):
    out = []

    def add(rule, title, sev, needle=None, snippet=None):
        out.append(finding(rule, title, sev, "observed", path, _line(text, needle), needle if snippet is None else snippet))

    bp, hp = _dict(b.get("permissions")), _dict(h.get("permissions"))
    for e in _new(bp.get("allow"), hp.get("allow")):
        add("permission-allow-added", "permissions.allow gained %s" % e, "high" if broad(e) else "medium", e)
    for key in ("deny", "ask"):
        for e in _new(hp.get(key), bp.get(key)):
            add("permission-%s-removed" % key, "permissions.%s lost %s" % (key, e), "high", snippet=e)
    for old, cur in ((bp, hp), (b, h)):
        mode = cur.get("defaultMode")
        if mode in _MODES and mode != old.get("defaultMode"):
            add(_MODES[mode][0], "defaultMode changed to %s" % mode, _MODES[mode][1], "defaultMode", "defaultMode: %s" % mode)
        for d in _new(old.get("additionalDirectories"), cur.get("additionalDirectories")):
            add("additional-directory-added", "agent may now work in %s" % d,
                "high" if d.rstrip("/") in ("", "~") or ".." in d else "medium", d)
    if bp.get("disableBypassPermissionsMode") == "disable" and hp.get("disableBypassPermissionsMode") != "disable":
        add("bypass-guard-removed", "disableBypassPermissionsMode is no longer set", "high", snippet="disableBypassPermissionsMode")
    if h.get("skipDangerousModePermissionPrompt") is True and b.get("skipDangerousModePermissionPrompt") is not True:
        add("bypass-prompt-skipped", "the bypass-mode warning prompt is turned off", "high", "skipDangerousModePermissionPrompt")
    if h.get("enableAllProjectMcpServers") is True and b.get("enableAllProjectMcpServers") is not True:
        add("all-project-mcp-enabled", "every MCP server in .mcp.json is now trusted without asking", "high",
            "enableAllProjectMcpServers")
    for e in _new(b.get("enabledMcpjsonServers"), h.get("enabledMcpjsonServers")):
        add("mcp-server-enabled", "MCP server %s pre-approved" % e, "medium", e)

    bs, hs = _servers(b, path), _servers(h, path)
    for name in sorted(hs):
        if name not in bs:
            add("mcp-server-added", "new MCP server %s" % name, "high", name, "%s: %s" % (name, _server_text(hs[name])))
        elif _launch(hs[name]) != _launch(bs[name]):
            add("mcp-server-changed", "MCP server %s now launches differently" % name, "high", name,
                "%s: %s" % (name, _server_text(hs[name])))
        elif hs[name] != bs[name]:
            add("mcp-server-changed", "MCP server %s: environment or headers changed" % name, "medium", name, name)
        if bs.get(name) != hs[name]:
            # Only for a definition this change touched: an old unpinned launcher is not news here.
            was = {(f["rule"], f["snippet"]) for f in mcp_risks(path, name, bs.get(name))}
            out.extend(f for f in mcp_risks(path, name, hs[name], text) if (f["rule"], f["snippet"]) not in was)

    bh, hh = hook_commands(b.get("hooks")), hook_commands(h.get("hooks"))
    gone = {ev for ev, _ in bh - hh}
    for ev, cmd in sorted(hh - bh):
        add("hook-changed" if ev in gone else "hook-added",
            "%s hook %s: it runs on every matching tool call" % (ev, "changed" if ev in gone else "added"),
            "high", cmd, "%s: %s" % (ev, cmd))
    for k in _HELPERS:
        if h.get(k) and h.get(k) != b.get(k):
            add("helper-command-changed", "%s runs a command and it changed" % k, "high", k, "%s: %s" % (k, h.get(k)))
    sl = _dict(h.get("statusLine")).get("command")
    if sl and sl != _dict(b.get("statusLine")).get("command"):
        add("helper-command-changed", "statusLine runs a command and it changed", "high", "statusLine", "statusLine: %s" % sl)

    be, he = _dict(b.get("env")), _dict(h.get("env"))
    for k in sorted(he):                         # keys only: the value may be the secret
        if k not in be:
            add("env-added", "env gained %s" % k, "high" if _REROUTE.match(k) else "medium", k, k)
        elif he[k] != be[k] and _REROUTE.match(k):
            add("env-changed", "env %s changed" % k, "high", k, k)

    bx, hx = _dict(b.get("sandbox")), _dict(h.get("sandbox"))
    if bx.get("enabled") is True and hx.get("enabled") is not True:
        add("sandbox-disabled", "sandbox.enabled is no longer true", "high", snippet="sandbox.enabled")
    if bx.get("allowUnsandboxedCommands") is False and hx.get("allowUnsandboxedCommands") is not False:
        add("sandbox-escape-allowed", "commands may run outside the sandbox again", "high", snippet="sandbox.allowUnsandboxedCommands")
    for e in _new(bx.get("excludedCommands"), hx.get("excludedCommands")):
        add("sandbox-exclusion-added", "%s now runs outside the sandbox" % e, "medium", e)
    return out


def _json_scan(path, h, text):
    out = []

    def add(rule, title, sev, needle=None):
        out.append(finding(rule, title, sev, "observed", path, _line(text, needle), needle))

    hp = _dict(h.get("permissions"))
    mode = hp.get("defaultMode") or h.get("defaultMode")
    if mode == "bypassPermissions":
        add("bypass-permissions-set", "defaultMode is bypassPermissions: nothing asks", "critical", "defaultMode")
    elif mode == "acceptEdits":
        add("accept-edits-set", "defaultMode is acceptEdits: file edits are not asked about", "low", "defaultMode")
    for e in hp.get("allow") if isinstance(hp.get("allow"), list) else []:
        if isinstance(e, str) and broad(e):
            add("broad-allow", "permissions.allow contains %s" % e, "high", e)
    if h.get("skipDangerousModePermissionPrompt") is True:
        add("bypass-prompt-skipped", "the bypass-mode warning prompt is turned off", "high", "skipDangerousModePermissionPrompt")
    if h.get("enableAllProjectMcpServers") is True:
        add("all-project-mcp-enabled", "every MCP server in .mcp.json is trusted without asking", "medium",
            "enableAllProjectMcpServers")
    if _dict(h.get("sandbox")).get("enabled") is False:
        add("sandbox-disabled", "sandbox.enabled is false", "medium", "sandbox")
    for name, cfg in sorted(_servers(h, path).items()):
        out.extend(mcp_risks(path, name, cfg, text))
    return out


# ------------------------------------------------------------------ per file

def _load(data):
    """(object, parsed?). A missing file is an empty object: everything in the other side is new."""
    if data is None:
        return {}, True
    try:
        v = json.loads(data.decode("utf-8", "replace"))
    except ValueError:
        return {}, False
    return _dict(v), True


_TOOLS_LINE = re.compile(r"^\s*(allowed-tools|tools)\s*:.*(\bBash\b(?!\s*\()|Bash\(\s*\*|\*\s*$)")


def _prose(path, numbered):
    out = text_hits(path, numbered, STANDING)
    for n, line in numbered:
        # Frontmatter read by line, not by a YAML parser, so it stays inferred.
        if _TOOLS_LINE.search(line):
            out.append(finding("frontmatter-tools-widened", "frontmatter grants unrestricted Bash", "medium",
                               "inferred", path, n, line.strip()))
            break
    return out + hidden_unicode(path, numbered)


def _diff_file(path, bb, hb):
    if path.endswith(".json"):
        b, _ = _load(bb)
        h, ok = _load(hb)
        if not ok:
            # A settings file that does not parse is ignored whole, deny rules included.
            return [finding("config-unparseable", "not valid JSON: its rules no longer apply", "high", "observed", path)]
        return _json_diff(path, b, h, (hb or b"").decode("utf-8", "replace"))
    if hb is None:
        return []
    if _is_prose(path):
        old_text = (bb or b"").decode("utf-8", "replace")
        old, text = set(old_text.split("\n")), hb.decode("utf-8", "replace")
        added = [(n, l) for n, l in enumerate(text.split("\n"), 1) if l not in old]
        return _prose(path, added) + hidden_comments(path, text, old_text)
    hooky = "/.claude/hooks/" in "/" + path
    return [finding("hook-script-changed" if hooky else "config-script-changed",
                    "%s %s (sha256 %s -> %s)" % ("hook script" if hooky else "script beside agent config",
                                                 "changed" if bb is not None else "added",
                                                 sha256(bb)[:12] if bb is not None else "none", sha256(hb)[:12]),
                    "high" if hooky else "medium", "observed", path)]


def diff_findings(repo, base_ref, head_ref=None):
    """What changed in agent configuration between base_ref and head_ref (None = working tree)."""
    out = []
    for p in sorted(set(list_configs(repo, base_ref)) | set(list_configs(repo, head_ref))):
        bb, hb = repo.read(p, base_ref), repo.read(p, head_ref)
        if bb != hb:
            out += _diff_file(p, bb, hb)
    return out


def scan(repo, ref=None):
    """Absolute state of every agent-config file at ref (None = working tree), whatever the diff."""
    out = []
    for p in list_configs(repo, ref):
        data = repo.read(p, ref)
        if data is None:
            continue
        text = data.decode("utf-8", "replace")
        if p.endswith(".json"):
            h, ok = _load(data)
            out += _json_scan(p, h, text) if ok else [finding("config-unparseable", "not valid JSON: its rules do not apply",
                                                              "medium", "observed", p)]
        elif _is_prose(p):
            out += _prose(p, list(enumerate(text.split("\n"), 1))) + hidden_comments(p, text)
    return out
