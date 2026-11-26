"""AP201: Hardcoded secret (high-precision, vendor-specific token formats only)."""

from __future__ import annotations

import os
import re
from collections.abc import Iterable
from dataclasses import dataclass
from fnmatch import fnmatch
from pathlib import Path

from apiposture.core.models.endpoint import Endpoint
from apiposture.core.models.enums import EndpointType, Framework, Severity
from apiposture.core.models.finding import Finding

RULE_ID = "AP201"
RULE_NAME = "Hardcoded secret"

# Directories never scanned (matched against path parts relative to the scan root).
SKIP_DIRS: frozenset[str] = frozenset(
    {
        "test", "tests", "spec", "fixtures", "testdata", "samples", "examples",
        "docs", "venv", ".venv", "site-packages", "node_modules", "build", "dist",
        "__pycache__", ".git",
    }
)  # fmt: skip

SKIP_FILE_GLOBS: tuple[str, ...] = ("test_*.py", "*_test.py", "conftest.py")

# Values containing any of these (case-insensitive) are treated as placeholders.
PLACEHOLDER_MARKERS: tuple[str, ...] = (
    "example", "xxxx", "your_", "your-", "<", ">", "${", "{{", "changeme",
    "dummy", "fake", "sample", "placeholder", "redacted", "akiaiosfodnn7example",
)  # fmt: skip

# (type, pattern). Only vendor-specific formats with fixed prefixes/lengths.
SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AWS access key ID", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GCP API key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("GitHub token", re.compile(r"\b(ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{36}\b")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[0-9A-Za-z_]{82}\b")),
    ("GitLab personal access token", re.compile(r"\bglpat-[0-9A-Za-z\-_]{20,}\b")),
    ("Stripe live secret key", re.compile(r"\b(sk|rk)_live_[0-9A-Za-z]{24,}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b")),
    (
        "Slack webhook",
        re.compile(
            r"https://hooks\.slack\.com/services/T[0-9A-Z]{8,}/B[0-9A-Z]{8,}/[0-9A-Za-z]{24}"
        ),
    ),
    ("SendGrid API key", re.compile(r"\bSG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43}\b")),
    ("npm token", re.compile(r"\bnpm_[0-9A-Za-z]{36}\b")),
    ("DigitalOcean token", re.compile(r"\bdop_v1_[0-9a-f]{64}\b")),
    (
        "Private key",
        re.compile(
            r"-----BEGIN (RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY( BLOCK)?-----"
        ),
    ),
)

_ENV_NAME = re.compile(r"^(\.env(\..+)?|.+\.env)$")
_SETTINGS_NAME = re.compile(r"^settings([._-].+)?\.(ya?ml|json)$", re.IGNORECASE)
_MAX_BYTES = 1_000_000


@dataclass(frozen=True)
class SecretMatch:
    """A secret detected in text."""

    secret_type: str
    line_number: int
    redacted: str


def redact(value: str) -> str:
    """Return the first 4 characters followed by an ellipsis; never the full value."""
    return value[:4] + "…"


def is_placeholder(value: str) -> bool:
    """Check whether a matched value looks like a placeholder/example."""
    lowered = value.lower()
    return any(marker in lowered for marker in PLACEHOLDER_MARKERS)


def is_skipped_path(path: Path, root: Path | None = None) -> bool:
    """Check whether a path is in a directory or file that should not be scanned."""
    rel = path
    if root is not None:
        try:
            rel = path.relative_to(root)
        except ValueError:
            rel = path
    parts = rel.parts[:-1] if root is not None else ()
    if any(p.lower() in SKIP_DIRS for p in parts):
        return True
    return any(fnmatch(path.name, g) for g in SKIP_FILE_GLOBS)


def is_candidate_file(path: Path) -> bool:
    """Whether the file type is scanned for secrets (.py, .env*, simple settings files)."""
    name = path.name
    return path.suffix == ".py" or bool(_ENV_NAME.match(name) or _SETTINGS_NAME.match(name))


def scan_text(text: str) -> list[SecretMatch]:
    """Scan text; one match per (line, type), placeholders skipped."""
    results: list[SecretMatch] = []
    seen: set[tuple[int, str]] = set()
    for line_number, line in enumerate(text.splitlines(), start=1):
        for secret_type, pattern in SECRET_PATTERNS:
            for m in pattern.finditer(line):
                value = m.group(0)
                if is_placeholder(value) or (line_number, secret_type) in seen:
                    continue
                seen.add((line_number, secret_type))
                results.append(SecretMatch(secret_type, line_number, redact(value)))
    return results


def _make_finding(path: Path, match: SecretMatch) -> Finding:
    endpoint = Endpoint(
        route=str(path),
        methods=[],
        file_path=path,
        line_number=match.line_number,
        framework=Framework.UNKNOWN,
        endpoint_type=EndpointType.FUNCTION,
        function_name="<module>",
    )
    return Finding(
        rule_id=RULE_ID,
        rule_name=RULE_NAME,
        severity=Severity.HIGH,
        message=f"Hardcoded {match.secret_type} detected ({match.redacted})",
        endpoint=endpoint,
        recommendation=(
            "Revoke and rotate this credential, then load it from an environment "
            "variable or a secrets manager."
        ),
    )


def scan_file(path: Path, root: Path | None = None) -> list[Finding]:
    """Scan one file for hardcoded secrets."""
    if is_skipped_path(path, root) or not is_candidate_file(path):
        return []
    try:
        if path.stat().st_size > _MAX_BYTES:
            return []
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []
    return [_make_finding(path, m) for m in scan_text(text)]


def find_extra_files(root: Path) -> list[Path]:
    """Find .env and settings yaml/json files under a directory."""
    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d.lower() not in SKIP_DIRS]
        for name in filenames:
            if name.endswith(".py"):
                continue
            p = Path(dirpath) / name
            if is_candidate_file(p):
                found.append(p)
    return sorted(found)


def scan_paths(files: Iterable[Path], root: Path | None = None) -> list[Finding]:
    """Scan a collection of files."""
    findings: list[Finding] = []
    for f in files:
        findings.extend(scan_file(f, root))
    return findings
