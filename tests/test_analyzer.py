import json, pathlib, pytest
from iam_analyzer.analyzer import (analyze_identity_policy, analyze_trust_policy,
                                   load_policy, PolicyError)
from iam_analyzer.cli import main

S = pathlib.Path(__file__).parent.parent / "samples"

def ids(findings): return {f.rule_id for f in findings}

def test_admin_is_critical():
    f = analyze_identity_policy(load_policy(S / "admin_policy.json"))
    assert [x.severity for x in f] == ["CRITICAL"]

def test_overbroad_policy_flags_wildcard_passrole_and_secrets():
    f = analyze_identity_policy(load_policy(S / "app_policy_overbroad.json"))
    assert {"IAM002", "IAM003", "IAM004"} <= ids(f)

def test_scoped_policy_is_clean():
    assert analyze_identity_policy(load_policy(S / "app_policy_scoped.json")) == []

def test_deny_statements_ignored():
    doc = {"Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]}
    assert analyze_identity_policy(doc) == []

def test_notaction_flagged():
    doc = {"Statement": [{"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}]}
    assert "IAM005" in ids(analyze_identity_policy(doc))

def test_trust_untrusted_account_and_root():
    f = analyze_trust_policy(load_policy(S / "trust_cross_account.json"), ["333333333333"])
    assert {"TRUST002", "TRUST003"} <= ids(f)
    assert all(x.statement_index == 0 for x in f)

def test_trust_wildcard_principal():
    doc = {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}]}
    assert ids(analyze_trust_policy(doc)) == {"TRUST001"}

def test_invalid_policy_raises(tmp_path):
    p = tmp_path / "bad.json"; p.write_text('{"Version": "2012-10-17"}')
    with pytest.raises(PolicyError):
        load_policy(p)

def test_cli_exit_codes(capsys):
    assert main([str(S / "app_policy_scoped.json")]) == 0
    assert main([str(S / "admin_policy.json"), "--format", "json"]) == 1
    out = capsys.readouterr().out
    assert "IAM001" in out
