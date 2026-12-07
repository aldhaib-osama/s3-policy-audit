#!/usr/bin/env python3
"""s3-policy-audit: offline static audit of S3 bucket policy JSON files.

Educational checker for learning IAM/S3 access-control basics.
Reads a bucket policy JSON file and reports findings as JSON.
It never calls AWS; it reads a file you give it.
"""
import json
import sys

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}

WRITE_ACTIONS = {"s3:putobject", "s3:deleteobject", "s3:putbucketpolicy",
                 "s3:putbucketacl", "s3:deletebucket"}


def as_list(value):
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def principal_is_public(principal):
    if principal == "*":
        return True
    if isinstance(principal, dict):
        for key in ("AWS", "Service", "Federated"):
            for v in as_list(principal.get(key)):
                if v == "*":
                    return True
    return False


def actions_of(statement):
    raw = statement.get("Action", statement.get("NotAction"))
    return [a.lower() for a in as_list(raw) if isinstance(a, str)]


def audit_statement(statement, index):
    findings = []
    sid = statement.get("Sid") or "statement-%d" % index
    where = "Sid=%s" % sid
    effect = statement.get("Effect", "")
    actions = actions_of(statement)
    resources = as_list(statement.get("Resource"))
    public = principal_is_public(statement.get("Principal"))
    has_condition = bool(statement.get("Condition"))

    if effect != "Allow":
        return findings

    if public and not has_condition:
        findings.append({
            "severity": "high", "statement": where,
            "finding": "Allow grants access to a public principal (*) with no Condition",
        })
    elif public and has_condition:
        findings.append({
            "severity": "medium", "statement": where,
            "finding": "Public principal (*) is limited by a Condition; review the condition carefully",
        })

    if "*" in actions or "s3:*" in actions:
        findings.append({
            "severity": "medium", "statement": where,
            "finding": "Wildcard action grants every S3 permission in one statement",
        })

    if "*" in resources or not resources:
        findings.append({
            "severity": "medium", "statement": where,
            "finding": "Wildcard or missing Resource; the statement is not scoped to a bucket/prefix",
        })

    writes = WRITE_ACTIONS.intersection(actions)
    if public and (writes or "*" in actions or "s3:*" in actions):
        findings.append({
            "severity": "high", "statement": where,
            "finding": "Public principal can write or delete objects (%s)"
                       % (", ".join(sorted(writes)) if writes else "all actions"),
        })

    return findings


def audit_policy(policy):
    if not isinstance(policy, dict):
        raise ValueError("Policy document must be a JSON object")
    if "Version" not in policy:
        version_findings = [{
            "severity": "low", "statement": "document",
            "finding": "No Version field; '2012-10-17' is the current policy language version",
        }]
    else:
        version_findings = []
    statements = policy.get("Statement")
    if statements is None:
        raise ValueError("Policy has no Statement array")
    findings = list(version_findings)
    for i, stmt in enumerate(as_list(statements)):
        if not isinstance(stmt, dict):
            findings.append({
                "severity": "low", "statement": "statement-%d" % i,
                "finding": "Statement is not a JSON object; skipped",
            })
            continue
        findings.extend(audit_statement(stmt, i))
    findings.sort(key=lambda f: SEVERITY_ORDER.get(f["severity"], 3))
    return findings


def main(argv):
    if len(argv) != 2:
        print("usage: python s3_policy_audit.py POLICY.json", file=sys.stderr)
        return 2
    with open(argv[1], "r", encoding="utf-8") as fh:
        policy = json.load(fh)
    findings = audit_policy(policy)
    print(json.dumps({"file": argv[1], "findings": findings,
                      "count": len(findings)}, indent=2))
    return 1 if any(f["severity"] == "high" for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
