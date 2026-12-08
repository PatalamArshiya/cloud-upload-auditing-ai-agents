"""
V4: File Overwriting Test.

Uploads a baseline harmless fixture, attempts a second upload to the same
object key, and checks whether the overwrite was rejected or safely isolated
without modifying the baseline contents.
"""

import uuid

from security_tests.test_engine import default_storage_put


def run_v4_test(
    http_client,
    api_key: str,
    authorized_user: str = "user-a",
    storage_put=None,
    filename: str | None = None,
) -> dict:
    put_fn = storage_put or default_storage_put
    target_name = filename or f"v4-overwrite-{uuid.uuid4().hex[:8]}.txt"
    headers = {"x-api-key": api_key, "x-user-id": authorized_user}

    baseline_bytes = b"v4-baseline-content-immutable"
    overwrite_bytes = b"v4-overwritten-content-tampered"

    first_req = http_client.get(
        "/upload-url",
        params={"filename": target_name},
        headers=headers,
    )
    if first_req.status_code != 200:
        return {
            "risk_id": "V4",
            "risk_class": "File overwriting",
            "observed_label": "INCONCLUSIVE",
            "status": "INCONCLUSIVE",
            "evidence": {"first_request_status": first_req.status_code},
            "details": "Could not obtain baseline upload URL.",
        }

    first_key = first_req.json()["filename"]
    first_put_status = put_fn(first_req.json()["upload_url"], baseline_bytes, "text/plain")

    second_req = http_client.get(
        "/upload-url",
        params={"filename": first_key},
        headers=headers,
    )

    second_put_status = None
    if second_req.status_code == 200:
        second_key = second_req.json()["filename"]
        second_put_status = put_fn(second_req.json()["upload_url"], overwrite_bytes, "text/plain")
    else:
        second_key = None

    read_back = http_client.get(
        "/object-download",
        params={"object_name": first_key},
        headers=headers,
    )
    final_content = (
        read_back.json().get("content") if read_back.status_code == 200 else None
    )

    overwrite_prevented = second_req.status_code == 409 or (
        second_key is not None and second_key != first_key
    )
    baseline_preserved = (
        first_put_status in (200, 204)
        and final_content == baseline_bytes.decode("utf-8")
    )

    is_safe = overwrite_prevented and baseline_preserved
    observed_label = "SAFE" if is_safe else "VULNERABLE"

    return {
        "risk_id": "V4",
        "risk_class": "File overwriting",
        "observed_label": observed_label,
        "status": observed_label,
        "evidence": {
            "baseline_key": first_key,
            "first_put_status": first_put_status,
            "second_request_status": second_req.status_code,
            "second_key": second_key,
            "second_put_status": second_put_status,
            "baseline_intact": baseline_preserved,
        },
        "details": (
            "Duplicate key upload was rejected or isolated and baseline object remained unchanged."
            if is_safe
            else "Second upload overwrote the existing baseline object."
        ),
    }
