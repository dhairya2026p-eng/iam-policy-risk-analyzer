# iam-policy-risk-analyzer

Offline static analysis of AWS IAM identity policies and role trust policies, for least-privilege reviews and CI gates.

> Representative portfolio project. Written independently with synthetic sample policies. It contains no employer or client code, data or internal tooling.

## Business problem

Over-permissive IAM policies are one of the most common causes of cloud security incidents. Security teams reviewing access findings spend most of their time on the same questions: is this an admin grant, can this role escalate its own privileges, and who outside the account can assume it? This tool answers those questions in seconds and explains how to fix each one.

## What it checks

| Rule | Severity | Finding |
|---|---|---|
| IAM001 | Critical | `Action: "*"` on `Resource: "*"` (full admin) |
| IAM002 | High | Service-wide wildcards such as `s3:*` |
| IAM003 | High / Medium | Privilege-escalation actions (`iam:PassRole`, `iam:CreatePolicyVersion`, `iam:AttachRolePolicy`, ...) |
| IAM004 | Medium | Sensitive data actions on every resource with no condition |
| IAM005 | High | `Allow` with `NotAction` |
| TRUST001 | Critical | Role assumable by any principal (`*`) |
| TRUST002 | High | Cross-account trust to an account not on the approved list |
| TRUST003 | Medium | Whole-account (`:root`) trust without conditions |
| TRUST004 | High | Federated (OIDC/SAML) trust without audience or subject conditions |

## Tech stack

Python 3.10+ standard library only. pytest. GitHub Actions.

```
policy JSON ──► validate ──► rule checks ──► sorted findings ──► text / JSON report ──► CI exit code
```

## Usage

```bash
git clone https://github.com/dhairya2026p-eng/iam-policy-risk-analyzer
cd iam-policy-risk-analyzer
python -m iam_analyzer.cli samples/app_policy_overbroad.json
python -m iam_analyzer.cli --trust --trusted-account 333333333333 samples/trust_cross_account.json
python -m iam_analyzer.cli samples/*.json --format json > report.json
```

Sample output:

```
samples/app_policy_overbroad.json: 4 finding(s)
  [HIGH] IAM002 stmt 0: Service-wide wildcard actions: s3:*.
      fix: List the individual API actions used (check access logs for actual usage).
  [HIGH] IAM003 stmt 1: Privilege-escalation capable actions: iam:PassRole.
      fix: Restrict to specific role/user ARNs and add conditions such as iam:PassedToService.
  ...
```

Exit codes: `0` clean, `1` a finding at or above `--fail-on` (default `HIGH`), `2` unreadable or invalid input. Use it as a pull-request gate on infrastructure-as-code repositories.

## Tests

```bash
pip install pytest
pytest -q
```

## Security considerations

- Reads local JSON only. It never calls AWS and needs no credentials.
- Sample account IDs (`111111111111`, `222222222222`, `333333333333`) are placeholders.
- Static analysis cannot see service control policies, permission boundaries or resource policies. Treat results as review input, not a final verdict.

## Limitations and next steps

- Does not evaluate `Condition` semantics beyond "present / absent".
- Next: permission-boundary and SCP awareness, unused-action detection from CloudTrail exports, SARIF output for GitHub code scanning.

## License

MIT
