"""Tests for AP201 hardcoded secret rule."""

from pathlib import Path

import pytest

from apiposture.core.analysis.project_analyzer import ProjectAnalyzer
from apiposture.core.configuration.loader import ApiPostureConfig, SuppressionConfig
from apiposture.core.models.enums import Severity
from apiposture.rules.secrets.ap201_hardcoded_secret import redact, scan_text

A = "ABCDEFGHJKLMNPQRSTUVWXYZ"
D = "0123456789"

TRUE_POSITIVES = {
    "aws": "AK" + "IA" + "Q3XK7PLM2NBV4RTY",
    "aws_session": "AS" + "IA" + "Q3XK7PLM2NBV4RTY",
    "gcp": "AI" + "za" + "SyD4f9Kq2LmN7pRtVwXyZ1aBcDeFgHiJkLm",
    "gh": "gh" + "p_" + "aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bD1fH3jL5",
    "gh_pat": "github" + "_pat_" + "aB3dE5gH7j" * 8 + "aB",
    "gitlab": "gl" + "pat-" + "aB3dE5gH7jK9mN1pQ3sT",
    "stripe": "sk" + "_live_" + "aB3dE5gH7jK9mN1pQ3sT5vW7",
    "stripe_rk": "rk" + "_live_" + "aB3dE5gH7jK9mN1pQ3sT5vW7",
    "slack": "xo" + "xb-" + "1234567890-aBcDeFgHiJ",
    "slack_hook": (
        "https://hooks." + "slack.com/services/" + "T0A1B2C3D/B0A1B2C3D/"
        + "aB3dE5gH7jK9mN1pQ3sT5vW7"
    ),
    "sendgrid": (
        "SG" + "." + "aB3dE5gH7jK9mN1pQ3sT5v" + "."
        + "aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bD1fH3jL5nP7rT9u"
    ),
    "npm": "npm" + "_" + "aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bD1fH3jL5",
    "do": "dop" + "_v1_" + "0a1b2c3d4e5f6789" * 4,
    "pem": "-----BEGIN " + "RSA PRIVATE KEY-----",
}


@pytest.mark.parametrize("name", sorted(TRUE_POSITIVES))
def test_true_positive(name: str) -> None:
    secret = TRUE_POSITIVES[name]
    matches = scan_text(f'KEY = "{secret}"\n')
    assert len(matches) == 1, name
    assert matches[0].line_number == 1
    assert secret not in matches[0].redacted
    assert matches[0].redacted == secret[:4] + "…"


@pytest.mark.parametrize(
    "line",
    [
        'k = "AKIAIOSFODNN7EXAMPLE"',
        'k = "AK' + 'IAXXXXXXXXXXXXXXXX"',
        'k = "gh' + 'p_your_token_goes_here_aaaaaaaaaaaaaaaaaa"',
        'k = "sk' + '_live_changemechangemechangeme12"',
        'k = "sk' + '_live_dummydummydummydummydummy"',
        'k = "npm' + '_fakefakefakefakefakefakefakefakefake"',
        'k = "pk' + '_live_aB3dE5gH7jK9mN1pQ3sT5vW7yZ"',
        'password = "hunter2hunter2"',
        'token = "abcdefghijklmnopqrstuvwxyz123456"',
        'k = "sk' + '_test_aB3dE5gH7jK9mN1pQ3sT5vW7"',
    ],
)
def test_false_positive(line: str) -> None:
    assert scan_text(line + "\n") == []


def test_one_finding_per_line_and_type() -> None:
    s = TRUE_POSITIVES["aws"]
    assert len(scan_text(f"a = '{s}'; b = '{s}'\n")) == 1


def test_redact() -> None:
    assert redact("abcdefgh") == "abcd…"


def _write(root: Path, rel: str, content: str) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")


def _scan(root: Path, config: ApiPostureConfig | None = None) -> list[tuple[str, int]]:
    result = ProjectAnalyzer(config).analyze(root)
    return [(Path(f.location.rsplit(":", 1)[0]).name, f.endpoint.line_number)
            for f in result.active_findings if f.rule_id == "AP201"]


def test_scans_py_env_and_settings(tmp_path: Path) -> None:
    line = f'KEY = "{TRUE_POSITIVES["aws"]}"\n'
    _write(tmp_path, "app/config.py", "x = 1\n" + line)
    _write(tmp_path, ".env", line)
    _write(tmp_path, "settings.json", '{"k": "' + TRUE_POSITIVES["npm"] + '"}')
    found = _scan(tmp_path)
    assert ("config.py", 2) in found
    assert (".env", 1) in found
    assert ("settings.json", 1) in found


@pytest.mark.parametrize(
    "rel",
    [
        "tests/a.py", "test/a.py", "spec/a.py", "fixtures/a.py", "testdata/a.py",
        "samples/a.py", "examples/a.py", "docs/a.py", "venv/a.py", ".venv/a.py",
        "site-packages/a.py", "node_modules/a.py", "build/a.py", "dist/a.py",
        "pkg/test_a.py", "pkg/a_test.py", "pkg/conftest.py", "tests/.env",
    ],
)
def test_skipped_paths(tmp_path: Path, rel: str) -> None:
    _write(tmp_path, rel, f'KEY = "{TRUE_POSITIVES["aws"]}"\n')
    assert _scan(tmp_path) == []


def test_severity_and_message_redacted(tmp_path: Path) -> None:
    _write(tmp_path, "a.py", f'KEY = "{TRUE_POSITIVES["gh"]}"\n')
    f = [x for x in ProjectAnalyzer().analyze(tmp_path).findings if x.rule_id == "AP201"]
    assert len(f) == 1
    assert f[0].severity == Severity.HIGH
    assert TRUE_POSITIVES["gh"] not in f[0].message
    assert "ghp_…" in f[0].message


def test_disabled_rule(tmp_path: Path) -> None:
    _write(tmp_path, "a.py", f'KEY = "{TRUE_POSITIVES["aws"]}"\n')
    assert _scan(tmp_path, ApiPostureConfig(disabled_rules=["AP201"])) == []


def test_suppression(tmp_path: Path) -> None:
    _write(tmp_path, "a.py", f'KEY = "{TRUE_POSITIVES["aws"]}"\n')
    cfg = ApiPostureConfig(suppressions=[SuppressionConfig("AP201", ".*a\\.py", "ok")])
    assert _scan(tmp_path, cfg) == []
    assert len(ProjectAnalyzer(cfg).analyze(tmp_path).suppressed_findings) == 1
