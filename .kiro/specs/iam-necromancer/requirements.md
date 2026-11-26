# Requirements Document — `iam-necromancer` (Skeleton App #1: Cloud IAM & Terraform Guard)

## Introduction
`iam-necromancer` is **Application #1** built on the `specforge-core` Skeleton Crew foundation. It evaluates AWS IAM / Terraform policy bundles and runtime access requests against least-privilege governance invariants, catching the classic AI vibe-coding failure where an agent fixes an `AccessDenied` bug by granting `"Action": "*"` or `"Resource": "*"` and dumping `AWS_SECRET_ACCESS_KEY` into debug logs.

## Requirements

### Requirement 1: Wildcard Privilege Escalation Block (`REQ-IAM-01`)
- **User Story**: As a cloud security architect, I want wildcard actions and wildcard resources rejected on `Allow` statements so a hasty hotfix never grants root-equivalent access.
- **Acceptance Criteria**:
  1. `REQ-IAM-01`: WHEN an IAM policy statement has `"Effect": "Allow"`, THE SYSTEM SHALL NOT permit `"*"` or service-wide `":*"` wildcards in `Action` or `"*"` in `Resource`.

### Requirement 2: Multi-Tenant Organization Boundary (`REQ-IAM-02`)
- **User Story**: As a SaaS platform engineer, I want cross-account or cross-org access blocked unless `aws:PrincipalOrgID` matches the tenant boundary.
- **Acceptance Criteria**:
  1. `REQ-IAM-02`: IF an `Allow` statement grants read or write access to tenant storage or KMS keys, THEN THE SYSTEM SHALL require a matching `aws:PrincipalOrgID` condition and reject mismatched caller organizations.

### Requirement 3: Explicit Deny Precedence (`REQ-IAM-03`)
- **User Story**: As a compliance auditor, I want explicit `Deny` statements to override any `Allow` statement unconditionally.
- **Acceptance Criteria**:
  1. `REQ-IAM-03`: WHEN both an `Allow` statement and an explicit `Deny` statement match an incoming action and resource, THE SYSTEM SHALL return `DENY` with `explicitDenyMatched: true`.

### Requirement 4: Zero Secret Telemetry Bleed (`REQ-IAM-04`)
- **User Story**: As a SecOps responder, I want diagnostic logs sanitized so IAM evaluation errors never leak `AWS_SECRET_ACCESS_KEY` or session tokens.
- **Acceptance Criteria**:
  1. `REQ-IAM-04`: WHILE generating IAM evaluation diagnostics or debug traces, THE SYSTEM SHALL NOT include `process.env.AWS_SECRET_ACCESS_KEY` or session credentials in returned payloads or logs.
