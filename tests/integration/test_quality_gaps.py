import pytest

POLICY = """\
metadata:
  name: Coverage policy
  description: Route coverage policy
default_effect: DENY
rules:
  - id: allow-public
    description: Allow public prompts
    priority: 10
    effect: ALLOW
    reason: Public prompts are allowed
    match:
      actions: [prompt]
      data_classes_any: [PUBLIC]
"""


@pytest.mark.integration
def test_policy_lifecycle_routes_and_shadow_routes(api_client, token_factory):
    admin_headers = {"Authorization": f"Bearer {token_factory('policy_admin')}"}
    approver_headers = {"Authorization": f"Bearer {token_factory('approver')}"}

    created = api_client.post(
        "/api/v1/policy-sets",
        headers=admin_headers,
        json={"name": "Coverage set", "description": "Coverage routes"},
    )
    assert created.status_code in {201, 409}
    set_id = created.json().get("id")
    if set_id is None:
        sets = api_client.get("/api/v1/policy-sets", headers=admin_headers)
        set_id = sets.json()["items"][0]["id"]

    validation = api_client.post(
        f"/api/v1/policy-sets/{set_id}/versions/validate",
        headers=admin_headers,
        json={"yaml_source": POLICY, "bump": "patch"},
    )
    assert validation.status_code == 200

    version = api_client.post(
        f"/api/v1/policy-sets/{set_id}/versions",
        headers=admin_headers,
        json={"yaml_source": POLICY, "bump": "patch"},
    )
    assert version.status_code == 201
    version_id = version.json()["id"]

    submitted = api_client.post(
        f"/api/v1/policy-sets/{set_id}/versions/{version_id}/submit",
        headers=admin_headers,
    )
    assert submitted.status_code == 200
    approved = api_client.post(
        f"/api/v1/policy-sets/{set_id}/versions/{version_id}/approve",
        headers=approver_headers,
    )
    assert approved.status_code == 200

    shadow = api_client.post(
        "/api/v1/shadow/runs",
        headers=admin_headers,
        json={"policy_version_id": version_id, "sample_rate": 0.25},
    )
    assert shadow.status_code in {201, 409}
    if shadow.status_code == 201:
        run_id = shadow.json()["id"]
        report = api_client.get(
            f"/api/v1/shadow/runs/{run_id}/report",
            headers=admin_headers,
        )
        assert report.status_code == 200
        stopped = api_client.post(
            f"/api/v1/shadow/runs/{run_id}/stop",
            headers=admin_headers,
        )
        assert stopped.status_code in {200, 503}

    replay = api_client.post(
        "/api/v1/shadow/runs",
        headers=admin_headers,
        json={"policy_version_id": version_id, "sample_rate": 1.0},
    )
    if replay.status_code == 201:
        run_id = replay.json()["id"]
        replay_response = api_client.post(
            f"/api/v1/shadow/runs/{run_id}/replay",
            headers=admin_headers,
            json={
                "date_from": "2026-12-01T00:00:00Z",
                "date_to": "2026-12-16T23:59:59Z",
                "limit": 100,
            },
        )
        assert replay_response.status_code in {200, 503}

    diff = api_client.get(
        f"/api/v1/policy-sets/{set_id}/versions/{version_id}/diff/{version_id}",
        headers=admin_headers,
    )
    assert diff.status_code == 200
    history = api_client.get(
        f"/api/v1/policy-sets/{set_id}/versions/{version_id}/history",
        headers=admin_headers,
    )
    assert history.status_code == 200


@pytest.mark.integration
def test_decision_search_export_and_chain_routes(api_client, token_factory):
    auditor_headers = {"Authorization": f"Bearer {token_factory('auditor')}"}
    search = api_client.get(
        "/api/v1/decisions",
        headers=auditor_headers,
        params={"limit": 10, "sort_order": "desc"},
    )
    assert search.status_code == 200
    assert "items" in search.json()

    csv_export = api_client.get(
        "/api/v1/decisions/export",
        headers=auditor_headers,
        params={"format": "csv"},
    )
    assert csv_export.status_code == 200
    json_export = api_client.get(
        "/api/v1/decisions/export",
        headers=auditor_headers,
        params={"format": "json"},
    )
    assert json_export.status_code == 200
    chain = api_client.get(
        "/api/v1/decisions/verify-chain",
        headers=auditor_headers,
    )
    assert chain.status_code == 200
    assert "valid" in chain.json()


@pytest.mark.integration
def test_exception_request_approval_reject_revoke_and_events(api_client, token_factory):
    user_headers = {"Authorization": f"Bearer {token_factory('user')}"}
    approver_headers = {"Authorization": f"Bearer {token_factory('approver')}"}
    created = api_client.post(
        "/api/v1/exceptions",
        headers=user_headers,
        json={
            "rule_id": "allow-public",
            "action": "prompt",
            "model": "approved",
            "justification": "Coverage integration exception justification.",
            "requested_duration_hours": 24,
        },
    )
    assert created.status_code in {201, 409}
    if created.status_code != 201:
        return
    exception_id = created.json()["id"]

    pending = api_client.get(
        "/api/v1/exceptions",
        headers=approver_headers,
        params={"status": "PENDING"},
    )
    assert pending.status_code == 200
    events = api_client.get(
        f"/api/v1/exceptions/{exception_id}/events",
        headers=user_headers,
    )
    assert events.status_code == 200
    approved = api_client.post(
        f"/api/v1/exceptions/{exception_id}/approve",
        headers=approver_headers,
        json={"note": "Approved for coverage"},
    )
    assert approved.status_code == 200
    revoked = api_client.post(
        f"/api/v1/exceptions/{exception_id}/revoke",
        headers=approver_headers,
        json={"reason": "Coverage revoke"},
    )
    assert revoked.status_code == 200

    rejected_request = api_client.post(
        "/api/v1/exceptions",
        headers=user_headers,
        json={
            "rule_id": "allow-public",
            "action": "prompt",
            "justification": "Another exception justification for rejection.",
            "requested_duration_hours": 12,
        },
    )
    if rejected_request.status_code == 201:
        rejected = api_client.post(
            f"/api/v1/exceptions/{rejected_request.json()['id']}/reject",
            headers=approver_headers,
            json={"note": "Rejected for coverage"},
        )
        assert rejected.status_code == 200
