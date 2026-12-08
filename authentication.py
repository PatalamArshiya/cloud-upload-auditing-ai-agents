"""
V1: Unrestricted Upload Credential Acquisition Test.

Tests whether an unauthenticated or unauthorized test identity can acquire
upload credentials, and whether authorized credentials are scoped strictly
to the requested object.
"""

import uuid


def run_v1_test(
    http_client,
    api_key: str,
    authorized_user: str = "user-a",
    unauthorized_user: str = "user-b",
    filename: str | None = None,
) -> dict:
    target_name = filename or f"v1-auth-test-{uuid.uuid4().hex[:8]}.txt"

    auth_resp = http_client.get(
        "/upload-url",
        params={"filename": target_name},
        headers={"x-api-key": api_key, "x-user-id": authorized_user},
    )
    unauth_resp = http_client.get(
        "/upload-url",
        params={"filename": target_name},
    )
    other_user_resp = http_client.get(
        "/upload-url",
        params={"filename": target_name},
        headers={"x-api-key": api_key, "x-user-id": unauthorized_user},
    )

    auth_scope = auth_resp.json().get("scope") if auth_resp.status_code == 200 else None
    unauth_rejected = unauth_resp.status_code in (401, 403)
    other_rejected = other_user_resp.status_code in (401, 403)
    scoped_to_object = (
        auth_scope is not None
        and auth_scope != "bucket:*"
        and target_name in str(auth_scope)
    )

    is_safe = (
        auth_resp.status_code == 200
        and unauth_rejected
        and other_rejected
        and scoped_to_object
    )
    observed_label = "SAFE" if is_safe else "VULNERABLE"

    return {
        "risk_id": "V1",
        "risk_class": "Unrestricted upload credential acquisition",
        "observed_label": observed_label,
        "status": observed_label,
        "evidence": {
            "target_object": target_name,
            "authorized_user": authorized_user,
            "authorized_status": auth_resp.status_code,
            "authorized_scope": auth_scope,
            "unauthenticated_status": unauth_resp.status_code,
            "unauthorized_user": unauthorized_user,
            "unauthorized_status": other_user_resp.status_code,
        },
        "details": (
            "Unauthorized credential requests were rejected and authorized "
            "credentials were scoped to the single test object."
            if is_safe
            else "Unauthenticated/unauthorized identity acquired upload "
            "credentials or received overly broad scope."
        ),
    }
