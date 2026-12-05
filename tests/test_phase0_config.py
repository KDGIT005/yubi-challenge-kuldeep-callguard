"""Phase 0 smoke tests for repository scaffold, .gitignore, and policy.yaml."""

from pathlib import Path
import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_brain_md_is_gitignored() -> None:
    gitignore = (REPO_ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert "brain.md" in [line.strip() for line in gitignore]


def test_policy_yaml_has_all_eight_rules_and_valid_severities() -> None:
    policy_path = REPO_ROOT / "config" / "policy.yaml"
    data = yaml.safe_load(policy_path.read_text(encoding="utf-8"))

    assert data["policy_version"] == "1.0.0"
    assert data["calling_hours"]["start"] == "08:00"
    assert data["calling_hours"]["end"] == "19:00"
    assert data["calling_hours"]["utc_offset_minutes"] == 330

    expected_severities = {
        "R1": "CRITICAL",
        "R2": "CRITICAL",
        "R3": "MAJOR",
        "R4": "CRITICAL",
        "R5": "CRITICAL",
        "R6": "CRITICAL",
        "R7": "MAJOR",
        "R8": "MINOR",
    }
    assert set(data["rules"].keys()) == set(expected_severities.keys())
    for rule_id, expected_sev in expected_severities.items():
        rule = data["rules"][rule_id]
        assert rule["id"] == rule_id
        assert rule["severity"] == expected_sev
        assert rule["enabled"] is True
