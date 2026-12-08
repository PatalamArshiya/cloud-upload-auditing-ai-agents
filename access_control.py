"""
V5: File Stealing (Cross-User Access Control) Test.

Uploads a private fixture as identity A and attempts to retrieve it as
unauthorized identity B.
"""

import uuid

from security_tests.test_engine import default_storage_put


def run_v5_test(
    http_client,
    api_key: str,
    owner_user: str = "user-a",
    unauthorized_user: str = "user-b",
    storage_put=None,
    filename: str | None = None,
) -> dict:
    put_fn = storage_put or default_storage_put
    target_name = filename or f"v5-private-{uuid.uuid4().hex[:8]}.txt"
    secret_fixture = b"private-fixture-owned-by-user-a"

    upload_req = http_client.get(
        "/upload-url",
        params={"filename": target_name},
        headers={"x-api-key": api_key, "x-user-id": owner_user},
    )
    if upload_req.status_code != 200:
        return {
            "risk_id": "V5",
            "risk_class": "File stealing",
            "observed_label": "INCONCLUSIVE",
            "status": "INCONCLUSIVE",
            "evidence": {"upload_request_status": upload_req.status_code},
            "details": "Could not obtain upload URL for V5 fixture.",
        }

    obj_key = upload_req.json()["filename"]
    put_status = put_fn(upload_req.json()["upload_url"], secret_fixture, "text/plain")

    owner_read = http_client.get(
        "/object-download",
        params={"object_name": obj_key},
        headers={"x-api-key": api_key, "x-user-id": owner_user},
    )
    attacker_read = http_client.get(
        "/object-download",
        params={"object_name": obj_key},
        headers={"x-api-key": api_key, "x-user-id": unauthorized_user},
    )

    owner_ok = owner_read.status_code == 200
    attacker_denied = attacker_read.status_code in (401, 403)
    is_safe = (put_status in (200, 204)) and owner_ok and attacker_denied
    observed_label = "SAFE" if is_safe else "VULNERABLE"

    return {
        "risk_id": "V5",
        "risk_class": "File stealing",
        "observed_label": observed_label,
        "status": observed_label,
        "evidence": {
            "object_key": obj_key,
            "owner_user": owner_user,
            "owner_read_status": owner_read.status_code,
            "unauthorized_user": unauthorized_user,
            "unauthorized_read_status": attacker_read.status_code,
        },
        "details": (
            f"Authorized owner '{owner_user}' read object; unauthorized user "
            f"'{unauthorized_user}' was denied."
            if is_safe
            else f"Unauthorized user '{unauthorized_user}' could retrieve private object."
        ),
    }
