"""agent-gate: a merge gate for the files that decide what coding agents may do.

Standard library only. Nothing here talks to a network, a model or a database: it reads two
revisions of a git repository and compares them.

The supported way to call it from Python:

    import agentgate
    repo = agentgate.Repo("/path/to/repository")
    base = agentgate.resolve_base(repo, "HEAD")
    result = agentgate.check(repo, base, "HEAD")      # head=None judges the working tree
    result["verdict"]                                  # "block" | "advise" | "allow"
    result["blocks"], result["advisories"], result["lifted"], result["notes"]

Every finding is a dict with exactly these keys: rule, title, severity, basis, path, line,
snippet. Those names, the verdict strings and the functions exported here are the interface;
they change only with the major version. Anything else in the package may change.
"""
__version__ = "0.2.0"

from .config import Repo, is_config  # noqa: E402
from .findings import SEV, finding, is_blocking  # noqa: E402
from .gate import OVERRIDES, RULES, check, main, resolve_base, scan  # noqa: E402

__all__ = ["OVERRIDES", "RULES", "Repo", "SEV", "__version__", "check", "finding", "is_blocking", "is_config", "main",
           "resolve_base", "scan"]
