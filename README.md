# s3-policy-audit

Offline static audit of S3 bucket policy JSON files, for learning IAM and S3 access-control basics.

You give it a bucket policy JSON file. It reports findings as JSON: public principals (`*`) with no condition, wildcard `s3:*` actions, wildcard or missing resources, and public write/delete permissions, each with a severity and the statement Sid.

## What it is

- An offline educational checker. It reads one JSON file and prints findings.
- A first-pass review aid before a bucket policy goes anywhere near an account.

## What it is NOT

- Not a full IAM policy evaluator. It does not resolve roles, SCPs, ACLs, or block-public-access settings.
- Not a safety certification. A clean run does not make a policy safe.
- It never calls AWS; it reads a file you give it.

## Usage

```
python s3_policy_audit.py example.json
```

`example.json` is fictional and intentionally dangerous so you can see every finding type. Exit code is 1 when any high-severity finding exists, 0 otherwise, so it can sit in a pipeline.

## Tests

```
python -m unittest -v
```

[VERIFY: run the tests yourself before citing the count in an interview.]

## Provenance

Initial code was AI-assisted. [TO FILL: Dahoba's own review notes.]
