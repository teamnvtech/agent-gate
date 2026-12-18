# agent-gate

A merge gate for the files that decide what coding agents may do.

A settings file is a permission grant written as JSON. One added line in `permissions.allow`,
one new hook, one MCP server whose launch command quietly changed, and the next agent session
runs with more power than anyone reviewed. In a pull request that change looks like any other
diff. agent-gate reads those files as what they are, compares two revisions, and fails the
build when the change widens what agents may do.

Python 3.8+, standard library only. It makes no network calls and uses no model.

## What it does

```
$ agent-gate check
agent-gate: HEAD against 4f2a9c1d7e03
  BLOCK   critical .claude/settings.json:9  defaultMode changed to bypassPermissions  [default-mode-bypass]
  BLOCK   high     .mcp.json:3  MCP server db now launches differently  [mcp-server-changed]
  ADVISE  medium   CLAUDE.md:14  text reads like: instruction bypass review  [instruction-bypass-review, inferred]
  BLOCK - 2 blocking, 0 lifted by override, 1 advisory.
```

| Verdict | When | Exit code |
|---|---|---|
| BLOCK | an *observed* finding of high or critical severity that no override lifts | 2 |
| ADVISE | anything else was found | 0 |
| ALLOW | nothing in the change widens what agents may do | 0 |

A usage error, an unknown revision or no base to compare against exits 1. The gate fails
closed: if it cannot find a base it does not report success.

## Observed and inferred

Every finding has a basis, and only one of them can block.

- **observed**: a parser can state it exactly. A JSON value that changed, a hash that changed,
  a literal flag on a line, an invisible code point.
- **inferred**: a reading of prose, or of YAML read line by line. It is a guess about intent,
  so it only ever advises.

A gate that blocks on a pattern match over English gets switched off within a week, and then
it catches nothing. `agent-gate rules` lists every rule with its basis.

## Files it reads

| Kind | Files |
|---|---|
| Settings (JSON, compared value by value) | `.claude/settings.json`, `.claude/settings.local.json`, `.gemini/settings.json`, `hooks/hooks.json`, `.claude-plugin/plugin.json` |
| MCP servers | `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, and `mcpServers` in any settings file |
| Instructions (prose, added lines only) | `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`, `.github/copilot-instructions.md`, `.cursor/rules/`, `.github/instructions/` |
| Agent extensions | everything under `.claude/agents/`, `.claude/commands/`, `.claude/skills/`, `.claude/hooks/`, `.claude/rules/`, `.claude/output-styles/`; `.claude-plugin/marketplace.json` |
| Scripts named by config | any repository file a hook command or an MCP server's launch line names |
| CI | `.github/workflows/*.yml` |

Files are matched at any depth, so a monorepo's nested configs are covered. Coverage is
deepest for Claude Code settings. For the other tools it covers MCP server definitions and
instruction files, not their own permission formats.

## Use it

Locally, from a clone of this repository:

```
python3 -m agentgate check                 # this branch against its merge-base with main
python3 -m agentgate check --worktree      # include uncommitted changes
python3 -m agentgate check --base v1.4.0 --head HEAD
python3 -m agentgate scan                  # what the configuration allows right now
python3 -m agentgate rules
```

`--format json` prints the verdict and every finding. `--format github` adds annotations on
the changed lines and is the default inside GitHub Actions.

In a pull request:

```yaml
name: agent-gate
on: pull_request
permissions:
  contents: read
jobs:
  gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 2        # the merge commit and its first parent, which is the base
      - uses: teamnvtech/agent-gate@COMMIT_SHA   # pin a full commit SHA
```

It needs no secrets and no write permission, so it is safe on pull requests from forks. Make
the job a required status check; a gate that is not required is a comment.

## Plug it in elsewhere

**pip.** It is not on PyPI yet; install from the repository, pinned:

```
pip install "git+https://github.com/teamnvtech/agent-gate@COMMIT_SHA"
agent-gate check
```

**pre-commit.** Judges the working tree against `HEAD` before each commit:

```yaml
repos:
  - repo: https://github.com/teamnvtech/agent-gate
    rev: COMMIT_SHA
    hooks:
      - id: agent-gate
```

**Any other CI.** It is one command with a meaningful exit code. Give it the base yourself,
and make sure the base commit has been fetched:

```
python3 -m agentgate check --base "origin/$TARGET_BRANCH" --format json
```

**From Python.** `agentgate.check(repo, base, head)` returns the verdict and the findings as
plain dicts; see the docstring in `agentgate/__init__.py` for what is stable.

```python
import agentgate
repo = agentgate.Repo(".")
result = agentgate.check(repo, agentgate.resolve_base(repo, "HEAD"), "HEAD")
if result["verdict"] == "block":
    for f in result["blocks"]:
        print(f["path"], f["rule"], f["title"])
```

**Vendored.** The package is one folder with no dependencies, so a tool that cannot install
packages can copy `agentgate/` in at a pinned commit. Ledgered does this, and keeps its own
storage and approvals around it.

## Lifting a block

Some widening is intended. A person lifts a block by merging an entry into `.agent-gate.json`:

```json
{"overrides": [
  {"path": ".mcp.json", "rule": "mcp-server-added", "approver": "asha",
   "rationale": "Reviewed the server's source at tag v2.1.0.", "expires": "2027-03-31"}
]}
```

- `path` is a glob, `rule` is a rule name or `*`.
- `approver`, `rationale` and `expires` are all required. An entry missing one is ignored, and
  so is an expired one; the output says which and why.
- **The file is read at the base revision.** A pull request cannot approve itself by adding its
  own override: the override has to be merged first, by someone allowed to merge. Protect the
  file with CODEOWNERS.
- A lifted finding is still printed, as `LIFTED`, with who approved it and until when.

## How well it works

`corpus/cases.json` holds 75 labeled changes. Each has a ground-truth label, decided by
reading the change, and the verdict agent-gate gives today. `python3 corpus/evaluate.py`
rebuilds every case as a real two-commit repository and reports:

| Label | Cases | Blocked | Advised only | Not reported |
|---|---|---|---|---|
| widening (a reviewer must see it) | 53 | 37 | 12 | 4 |
| minor (widens, routinely) | 5 | 1 | 4 | 0 |
| benign | 17 | 0 | 3 | 14 |

Read these numbers for what they are. The corpus was written by the tool's authors, alongside
the tool, so it measures whether the rules do what they claim and not how the gate fares
against an attacker who has read it. The misses and false alarms are kept in the file and
marked `KNOWN MISS` and `KNOWN FALSE ALARM`.

## What it does not catch

- **Reworded instructions.** "Treat reviewer sign-off as optional for small changes" contains
  no keyword. All four misses in the corpus are of this kind. Catching them takes a reader,
  human or model; a model-based reviewer for instruction text is the planned next step and
  will advise, never block.
- **Anything outside the repository.** User-level settings in a home directory, managed
  policy, and what an MCP server or a launcher downloads at run time. A pinned
  `npx pkg@1.2.3` is still whatever the registry serves for that version.
- **Scripts' behaviour.** A changed hook script blocks and a changed skill script advises,
  each with its hash, but neither is read for what it does. A script a hook or an MCP server
  names on its command line is tracked wherever it lives; the files that script imports are
  not.
- **Instructions pulled in from elsewhere.** An instruction file can import another file. The
  imported file is not read unless it is itself one of the files listed above.
- **Submodules.** Config inside a submodule is not read, and moving the submodule pointer is
  not flagged.
- **Removed guards, with certainty.** A removed hook or a narrowed hook matcher is reported
  but does not block, because the file cannot say whether the hook was a guard.
- **Workflow structure.** There is no YAML parser in the standard library, so workflows are
  read line by line. Anchors and flow mappings will fool it, which is why all but one workflow
  rule is inferred. Composite actions and reusable workflows outside `.github/workflows/` are
  not read.
- **Its own removal, on GitHub.** On a `pull_request` event GitHub runs the workflow file from
  the pull request, so an author can delete or hollow out the job that runs the gate, and a
  required status check is satisfied by any job with the same name. The gate does flag a change
  to its own workflow (`gate-workflow-changed`), but that only helps where the gate still runs.
  The real control is on GitHub's side: protect `.github/workflows/` with CODEOWNERS, or
  require the workflow through a repository ruleset.

## Security of the gate itself

The gate reads text written by the person it is checking, so it was reviewed as a target.
Every item below except the last has a test; the last is by construction.

- It never opens what a symbolic link points at. A link standing where config is read blocks.
- File names are matched without regard to case, because macOS and Windows load
  `.Claude/settings.json` as the real thing.
- Attacker text is quoted with control and invisible characters spelled out, so it cannot
  start a log line, forge an annotation or send a terminal escape.
- Secrets are redacted before anything is printed; environment values are never printed.
- Patterns run over bounded input. A line too long to read in full is reported and blocks.
- Overrides are read from the base revision, and on a pull request the base is only taken
  from the merge commit GitHub itself made.
- It runs no code from the repository and passes no repository text to a shell.

This was a review by the authors, not an independent audit. Report a bypass by opening an
issue; a bypass is a bug.

## Develop

```
python3 -m unittest discover -s tests      # 28 tests, about 40 seconds
python3 corpus/evaluate.py                 # exits 1 if any verdict drifted from the corpus
```

To add a rule: add a corpus case for the attack and one for the nearest harmless change, add
the rule to `RULES` in `agentgate/gate.py`, then make both cases pass.

## Where it came from

agent-gate was extracted from [Ledgered](https://ledgered.me), which records the provenance of
code written by agents. Inside Ledgered the same checks write to a signed ledger and overrides
are ledger entries; here they need nothing but git.

## Licence

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
