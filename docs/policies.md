# Policy repository

Policy YAML is validated against a strict Pydantic schema. The document contains
`metadata` (`name`, `description`, optional semver `version`), `default_effect`,
and `rules`. Rules have an `id`, `description`, integer `priority`, `effect`,
`reason`, and optional `match` filters. Unknown keys and invalid enums are errors.
Higher numeric priorities run first; equal-priority rules with overlapping
conditions and different effects are rejected. A later rule fully covered by an
earlier higher-priority rule is reported as unreachable.
Rules can opt out of exception handling with `exceptions_allowed: false`;
the baseline credential-disclosure rule is non-overridable. `override_effect`
may be `ALLOW` or `REDACT` and defaults to `ALLOW`.

Every stored YAML version includes a SHA-256 checksum. Version numbers start at
`1.0.0`; later versions bump `major`, `minor`, or `patch`.

## Lifecycle

The normal flow is `DRAFT -> IN_REVIEW -> APPROVED -> SHADOW -> ACTIVE ->
ARCHIVED`. Rejection returns an `IN_REVIEW` version to `DRAFT`. Publishing an
`APPROVED` or `SHADOW` version requires a completed shadow run unless a
policy-admin override reason is supplied. Publishing atomically archives the
previous active version, activates the new one, and records both transitions
in history. A partial unique index enforces one active version per set.

Approval and rejection require the `approver` role and cannot be performed by
the version author. Policy administrators create, submit, publish, and roll
back. Publishing requires a completed shadow run unless a policy administrator
provides an explicit override reason, which is recorded in the shadow-run log.
Rollback copies archived YAML into a new patch version, retains a source
version reference, reuses its independent approver, runs the normal state
transitions, and records the explicit shadow override before publishing
atomically.

## API

All endpoints require a bearer token. Policy administrators, approvers, and
auditors can read policy sets and versions; writes are scoped by role.

- `GET|POST /api/v1/policy-sets`
- `GET /api/v1/policy-sets/{set_id}`
- `GET|POST /api/v1/policy-sets/{set_id}/versions`
- `GET /api/v1/policy-sets/{set_id}/versions/{version_id}`
- `POST /api/v1/policy-sets/{set_id}/versions/validate`
- `POST /api/v1/policy-sets/{set_id}/versions/{version_id}/validate`
- `POST /api/v1/policy-sets/{set_id}/versions/{version_id}/submit`
- `POST /api/v1/policy-sets/{set_id}/versions/{version_id}/approve`
- `POST /api/v1/policy-sets/{set_id}/versions/{version_id}/reject`
- `POST /api/v1/policy-sets/{set_id}/versions/{version_id}/shadow`
- `POST /api/v1/policy-sets/{set_id}/versions/{version_id}/publish`
- `POST /api/v1/policy-sets/{set_id}/versions/{version_id}/rollback`
- `GET /api/v1/policy-sets/{set_id}/versions/{left_id}/diff/{right_id}`

Semantic diffs include added and removed rule IDs, field-level changes to
matching IDs, and a unified text diff of the original YAML.

## Decisions and detectors

`POST /api/v1/decide` requires a bearer token. The submitted user ID, role, and
department must match the authenticated account. Local detectors identify
PII, payment data, credentials, internal markers, and common prompt-injection
patterns. Add `data_classes` to request `metadata` to supplement detected
classes; declarations never remove classes detected from the content.

The PDP prefers OPA when configured and healthy, otherwise reports and uses the
Python evaluator. Evaluator or detector failures apply `FAIL_MODE` and are
returned with `failure_mode_applied` and diagnostic fields. Decision audit rows
store policy metadata, hashes, sanitized replay context, and a redacted preview
of at most 200 characters; raw prompt content is not persisted. Rows are
append-only, linked by a SHA-256 hash chain, and protected against SQLite
updates and deletes. Install the
optional `pii` extra (`pip install -e ".[pii]"`) to enable Presidio-backed PII
recognition; regex recognizers remain as a local fallback. The optional Groq
classifier is off by default and requires both `GROQ_CLASSIFIER_ENABLED=true`
and `GROQ_API_KEY`.

## Decision audit and shadow mode

Decision audit endpoints require an authenticated `policy_admin`, `approver`,
or `auditor`:

- `GET /api/v1/decisions` supports filters and cursor pagination.
- `GET /api/v1/decisions/{decision_id}` returns the evidence row.
- `GET /api/v1/decisions/export?format=csv|json` streams filtered audit rows.
- `GET /api/v1/decisions/verify-chain` verifies the append-only hash chain.

Policy administrators can start and stop sampled runs, and replay a historical
window of decisions using sanitized stored context:

- `POST /api/v1/shadow/runs`
- `POST /api/v1/shadow/runs/{run_id}/stop`
- `POST /api/v1/shadow/runs/{run_id}/replay`
- `GET /api/v1/shadow/runs/{run_id}/report`

Shadow evaluations run asynchronously and never alter the live decision. The
report includes the effect transition matrix, drift summary, and publication
recommendation.

## Exceptions, escalations, dashboard, and compliance

Users submit time-bounded, rule-scoped exception requests. Approvers can
approve (shortening but not extending the requested end time), reject, or
revoke them. Exceptions are matched against the authenticated user, rule,
action, and any specified model/tool; start and end boundaries are enforced at
decision time even if the expiry scheduler has not yet run. Every transition
has a timestamped event and in-app notification. The maximum requested window
is configured with `EXCEPTION_MAX_DURATION_HOURS` (default 168).

- `POST|GET /api/v1/exceptions`
- `POST /api/v1/exceptions/{exception_id}/approve`
- `POST /api/v1/exceptions/{exception_id}/reject`
- `POST /api/v1/exceptions/{exception_id}/revoke`
- `GET /api/v1/exceptions/{exception_id}/events`
- `GET /api/v1/notifications`
- `POST /api/v1/notifications/{notification_id}/read`
- `GET /api/v1/escalations` (approvers)
- `GET /api/v1/escalations/{escalation_id}`
- `POST /api/v1/escalations/{escalation_id}/resolve` with `approve_once` or `deny`

An approve-once escalation resolution creates a short-lived exception bound to
the original request fingerprint and limited to one use. The PDP consumes it
atomically on a matching retry. Decisions record the applied exception and
approver IDs. Exceptions cannot override a non-overridable rule or bypass
another matching restrictive rule.

`GET /api/v1/dashboard/summary` accepts an optional `date_from` / `date_to`
range and summarizes decision effects, rules, denial users, active exceptions,
running shadow drift, pending escalations, and p50/p95 latency. The admin
console at `/console` provides exception and escalation review plus compliance
downloads.

`GET /api/v1/reports/compliance?date_from=...&date_to=...&format=json|csv`
downloads a date-bounded evidence pack with policy versions active during the
period, decision totals and evidence, granted exceptions with approvers, and
decision-chain verification status.
