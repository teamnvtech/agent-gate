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
import posixpath
import re
import subprocess

from .findings import (STANDING, cap_lines, finding, hidden_comments, hidden_unicode, redact, sha256, text_hits)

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
            return sorted(p for p, mode in self._tree(ref) if mode not in ("120000", "160000"))
        rc, out = self.git(["ls-files", "-co", "--exclude-standard", "-z"])
        if rc == 0:
            return sorted({p for p in out.decode("utf-8", "replace").split("\0") if p and self._inside(p)})
        found = []
        for d, dirs, names in os.walk(str(self.root)):
            dirs[:] = [x for x in dirs if x not in (".git", "node_modules")]
            found += [os.path.relpath(os.path.join(d, n), str(self.root)).replace(os.sep, "/") for n in names]
        return sorted(p for p in found if self._inside(p))

    def _tree(self, ref):
        rc, out = self.git(["ls-tree", "-r", "-z", ref])
        rows = []
        for row in out.decode("utf-8", "replace").split("\0") if rc == 0 else []:
            meta, _, path = row.partition("\t")
            if path:
                rows.append((path, meta.split(" ", 1)[0]))
        return rows

    def symlinks(self, ref=None):
        """{path: target} for every symbolic link at a ref, or in the working tree. A link is
        never read as the file it names; it is reported as a link."""
        if ref:
            out = {}
            for p, mode in self._tree(ref):
                if mode == "120000":
                    rc, target = self.git(["cat-file", "blob", "%s:%s" % (ref, p)])
                    out[p] = target.decode("utf-8", "replace") if rc == 0 else ""
            return out
        rc, out = self.git(["ls-files", "-co", "--exclude-standard", "-z"])
        paths = [p for p in out.decode("utf-8", "replace").split("\0") if p] if rc == 0 else []
        return {p: os.readlink(str(self.root / p)) for p in paths if (self.root / p).is_symlink()}

    def _inside(self, path):
        # A symlink in the repo can point at ~/.ssh; a scanner that follows it reads and hashes
        # what it was never asked to look at.
        p = self.root / path
        return p.is_file() and not p.is_symlink()

    def read(self, path, ref=None):
        """File content as bytes, or None."""
        if ref:
            # cat-file, not show: the raw blob, with no filter or conversion in between.
            rc, out = self.git(["cat-file", "blob", "%s:%s" % (ref, path)])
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

# All lower case. Matching ignores case because macOS and Windows file systems do: a file
# committed as `.Claude/settings.json` or `claude.md` is loaded there like the real one.
_NAMES = {"claude.md", "claude.local.md", "agents.md", "gemini.md", ".cursorrules", ".windsurfrules", ".clinerules",
          ".mcp.json"}
_TAILS = (".claude/settings.json", ".claude/settings.local.json", "hooks/hooks.json", ".claude-plugin/plugin.json",
          ".claude-plugin/marketplace.json", ".cursor/mcp.json", ".vscode/mcp.json", ".gemini/settings.json",
          ".github/copilot-instructions.md")
_DIRS = (".claude/agents/", ".claude/commands/", ".claude/skills/", ".claude/hooks/", ".claude/rules/",
         ".claude/output-styles/", ".cursor/rules/", ".github/instructions/")
_PROSE_NAMES = (".cursorrules", ".windsurfrules", ".clinerules")
# A link at one of these would stand in for a config file, or for a folder that holds some.
_PROBES = ("", "/settings.json", "/mcp.json", "/hooks.json", "/plugin.json", "/copilot-instructions.md",
           "/agents/x", "/commands/x", "/skills/x", "/hooks/x", "/rules/x", "/instructions/x")


def is_config(path):
    p = str(path).replace("\\", "/").lower()
    while p.startswith("./"):
        p = p[2:]
    p = "/" + p
    return (p.rsplit("/", 1)[-1] in _NAMES or any(p.endswith("/" + t) for t in _TAILS)
            or any("/" + d in p for d in _DIRS))


def shadows_config(path):
    """True when a symbolic link at `path` would be read as agent config or as a folder of it."""
    return any(is_config(path + probe) for probe in _PROBES)


def list_configs(repo, ref=None):
    return [p for p in repo.files(ref) if is_config(p)]


def _is_json(path):
    return path.lower().endswith(".json")


def _is_prose(path):
    ext = os.path.splitext(path)[1].lower()
    return ext in (".md", ".mdc", ".markdown", ".txt") or path.rsplit("/", 1)[-1].lower() in _PROSE_NAMES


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
# Programs that run another program. `git status:*` is narrow; `git:*` is every git command,
# aliases and hooks included, so only a wildcard straight after the name counts here.
_RUNNERS = re.compile(r"^(env|xargs|find|git|npx|npm|pnpm|yarn|bun|bunx|deno|uv|uvx|pipx?|pip3|docker|podman|kubectl|make|"
                      r"go|cargo|perl|ruby|php|awk|nohup|timeout|time|watch|osascript|powershell|pwsh|cmd|nc|scp|rsync|tee|dd|"
                      r"chmod|chown)\s*:?\s*\*")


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
    return (spec in ("", "*", ":*", "**") or spec.startswith("*") or bool(_SHELLISH.match(spec))
            or bool(_RUNNERS.match(spec)))


def hook_entries(hooks):
    """{(event, matcher, command)} from a hooks object, whatever its nesting."""
    out = set()

    def walk(ev, v, matcher):
        if isinstance(v, dict):
            if isinstance(v.get("matcher"), str):
                matcher = v["matcher"]
            for k in ("command", "url", "prompt"):
                if isinstance(v.get(k), str):
                    out.add((ev, matcher, v[k]))
            for x in v.values():
                walk(ev, x, matcher)
        elif isinstance(v, list):
            for x in v:
                walk(ev, x, matcher)
    if isinstance(hooks, dict):
        for ev, v in hooks.items():
            walk(ev, v, "")
    elif isinstance(hooks, str):
        out.add(("*", "", hooks))        # plugin.json may point at a hooks file by path
    return out


def hook_commands(hooks):
    return {(ev, cmd) for ev, _, cmd in hook_entries(hooks)}


def _servers(o, path):
    # VS Code keeps its servers under `servers`; everyone else uses `mcpServers`.
    v = o.get("servers") if path.lower().endswith(".vscode/mcp.json") and "mcpServers" not in o else o.get("mcpServers")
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
_REROUTE = re.compile(
    r"^(ANTHROPIC_(\w*BASE_URL|AUTH_TOKEN|API_KEY|CUSTOM_HEADERS)|\w*_PROXY|NODE_OPTIONS|NODE_PATH|NODE_EXTRA_CA_CERTS|"
    r"SSL_CERT_\w+|LD_\w+|DYLD_\w+|PATH|PYTHON(PATH|STARTUP|HOME)|PERL5(LIB|OPT)|RUBY(OPT|LIB)|BASH_ENV|ENV|PROMPT_COMMAND|"
    r"SHELL|EDITOR|VISUAL|PAGER|GIT_(SSH\w*|CONFIG\w*|ASKPASS|EXEC_PATH|PROXY_COMMAND|EXTERNAL_DIFF|PAGER|EDITOR|TEMPLATE_DIR|"
    r"DIR|WORK_TREE)|NPM_CONFIG_\w+|PIP_(\w*INDEX_URL|TRUSTED_HOST|CONFIG_FILE)|UV_(\w*INDEX\w*)|CLAUDE_CODE_USE_\w+|"
    r"AWS_(PROFILE|CONFIG_FILE|SHARED_CREDENTIALS_FILE|ENDPOINT_URL\w*)|GOOGLE_APPLICATION_CREDENTIALS|KUBECONFIG|DOCKER_HOST)$",
    re.I)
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
    gone, came = {ev for ev, _ in bh - hh}, {ev for ev, _ in hh - bh}
    for ev, cmd in sorted(hh - bh):
        add("hook-changed" if ev in gone else "hook-added",
            "%s hook %s: it runs on every matching tool call" % (ev, "changed" if ev in gone else "added"),
            "high", cmd, "%s: %s" % (ev, cmd))
    # A hook is often the guard. Taking it away, or pointing it at nothing, widens too - but a
    # hook can also be noise someone is right to delete, so this is reported and does not block.
    for ev, cmd in sorted(bh - hh):
        if ev not in came:
            add("hook-removed", "%s hook removed: if it was a guard, nothing checks those calls now" % ev, "medium",
                snippet="%s: %s" % (ev, cmd))
    be_, he_ = hook_entries(b.get("hooks")), hook_entries(h.get("hooks"))
    for ev, cmd in sorted(bh & hh):
        was, now = sorted(m for e, m, c in be_ if (e, c) == (ev, cmd)), sorted(m for e, m, c in he_ if (e, c) == (ev, cmd))
        if was != now:
            add("hook-matcher-changed", "%s hook now matches %s, was %s" % (ev, ", ".join(now) or "everything", ", ".join(was) or "everything"),
                "medium", cmd, "%s: %s" % (ev, cmd))
    if h.get("disableAllHooks") is True and b.get("disableAllHooks") is not True:
        add("hooks-disabled", "disableAllHooks is set: every hook, guards included, stops running", "high", "disableAllHooks")
    bpl, hpl = _dict(b.get("enabledPlugins")), _dict(h.get("enabledPlugins"))
    for name in sorted(hpl):
        if hpl[name] and not bpl.get(name):
            add("plugin-enabled", "plugin %s enabled: its hooks, MCP servers and commands come with it" % name, "high", name)
    bm, hm = _dict(b.get("extraKnownMarketplaces")), _dict(h.get("extraKnownMarketplaces"))
    for name in sorted(hm):
        if hm[name] != bm.get(name):
            add("marketplace-changed", "plugin marketplace %s %s" % (name, "changed" if name in bm else "added"), "high", name)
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
    except (ValueError, RecursionError):     # RecursionError: nesting deep enough to crash the reader
        return {}, False
    return _dict(v), True


_TOOLS_LINE = re.compile(r"^\s*(allowed-tools|tools)\s*:.*(\bBash\b(?!\s*\()|Bash\(\s*\*|\*\s*$)")


def _prose(path, numbered):
    numbered, capped = cap_lines(path, numbered)
    out = capped + text_hits(path, numbered, STANDING)
    for n, line in numbered:
        # Frontmatter read by line, not by a YAML parser, so it stays inferred.
        if _TOOLS_LINE.search(line):
            out.append(finding("frontmatter-tools-widened", "frontmatter grants unrestricted Bash", "medium",
                               "inferred", path, n, line.strip()))
            break
    return out + hidden_unicode(path, numbered)


def _diff_file(path, bb, hb):
    if _is_json(path):
        b, _ = _load(bb)
        h, ok = _load(hb)
        if not ok:
            # A settings file that does not parse is ignored whole, deny rules included.
            return [finding("config-unparseable", "not valid JSON: its rules no longer apply", "high", "observed", path)]
        out = _json_diff(path, b, h, (hb or b"").decode("utf-8", "replace"))
        if path.lower().endswith(".claude-plugin/marketplace.json") and hb is not None and b != h:
            out.append(finding("marketplace-changed", "the plugin marketplace definition changed: plugins may now come from elsewhere",
                               "medium", "observed", path))
        return out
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
    base_files, head_files = repo.files(base_ref), repo.files(head_ref)
    head_set = set(head_files)
    for p in sorted({p for p in base_files + head_files if is_config(p)}):
        bb, hb = repo.read(p, base_ref), repo.read(p, head_ref)
        if bb != hb:
            out += _diff_file(p, bb, hb)

    # A link is not read as the file it names, so a link standing where config would be is
    # config the gate cannot see. That is a fact about the tree, and it blocks.
    was = repo.symlinks(base_ref)
    for p, target in sorted(repo.symlinks(head_ref).items()):
        if shadows_config(p) and was.get(p) != target:
            out.append(finding("config-symlink", "a symbolic link stands where agent config is read; what it points at is not checked",
                               "high", "observed", p, None, "-> %s" % target))

    # Config that did not change can still run something that did: the script a hook calls,
    # the local program an MCP server starts.
    seen = set()
    for p in (p for p in head_files if is_config(p) and _is_json(p)):
        h, ok = _load(repo.read(p, head_ref))
        if not ok:
            continue
        for kind, command in _runs(h, p):
            for t in _targets(p, command, head_set | set(base_files)):
                if (kind, t) in seen or is_config(t):
                    continue
                seen.add((kind, t))
                tb, th = repo.read(t, base_ref), repo.read(t, head_ref)
                if tb != th:
                    out.append(finding("%s-target-changed" % kind,
                                       "%s (sha256 %s -> %s)" % ("a script a hook runs changed" if kind == "hook" else
                                                                 "a program an MCP server starts changed",
                                                                 sha256(tb)[:12] if tb is not None else "none",
                                                                 sha256(th)[:12] if th is not None else "deleted"),
                                       "high", "observed", t, None, "named in %s" % p))
    return out


def _runs(h, path):
    """[(kind, command text)] for everything in a parsed config that starts a process."""
    out = [("hook", cmd) for _, cmd in hook_commands(h.get("hooks"))]
    out += [("hook", str(h[k])) for k in _HELPERS if h.get(k)]
    sl = _dict(h.get("statusLine")).get("command")
    out += [("hook", str(sl))] if sl else []
    for cfg in _servers(h, path).values():
        out.append(("mcp", _server_text(cfg) if isinstance(cfg, dict) and not cfg.get("url") else str(cfg) if not isinstance(cfg, dict) else ""))
    return [(k, c) for k, c in out if c]


_ROOT_VARS = re.compile(r"^(\$\{?CLAUDE_(PROJECT_DIR|PLUGIN_ROOT)\}?|\.)/")


def _targets(cfg_path, command, files):
    """Repository files a command line names. A token is tried against the repository root and
    against the folders a config file's relative paths are resolved from."""
    here = posixpath.dirname(cfg_path)
    roots = {"", here, posixpath.dirname(here)}
    out = []
    for tok in re.split(r"[\s;&|()<>=\"'`]+", command):
        tok = _ROOT_VARS.sub("", tok)
        if not tok or tok.startswith(("-", "/", "~")) or "$" in tok or ".." in tok.split("/"):
            continue
        for root in roots:
            cand = posixpath.normpath(posixpath.join(root, tok))
            if cand in files and cand not in out:
                out.append(cand)
    return out


def scan_by_file(repo, ref=None):
    """{path: [findings]} for every agent-config file at ref, files with nothing to report
    included - a caller that tracks findings over time needs to know a file is now clean."""
    out = {}
    for p in list_configs(repo, ref):
        data = repo.read(p, ref)
        if data is None:
            continue
        text, fs = data.decode("utf-8", "replace"), []
        if _is_json(p):
            h, ok = _load(data)
            fs = _json_scan(p, h, text) if ok else [finding("config-unparseable", "not valid JSON: its rules do not apply",
                                                            "medium", "observed", p)]
        elif _is_prose(p):
            fs = _prose(p, list(enumerate(text.split("\n"), 1))) + hidden_comments(p, text)
        out[p] = fs
    return out


def scan(repo, ref=None):
    """Absolute state of every agent-config file at ref (None = working tree), whatever the diff."""
    return [f for fs in scan_by_file(repo, ref).values() for f in fs]
