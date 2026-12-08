"""
V6: Callback Notification Spoofing Test.

Sends a fabricated callback for a dummy object without a valid signature and
checks whether application upload state was falsely marked as uploaded.
Optionally compares against a genuinely signed callback for an existing object.
"""

import hashlib
import hmac
import uuid


def sign_callback(secret: str, bucket: str, object_name: str, event: str) -> str:
    payload = f"{bucket}:{object_name}:{event}".encode("utf-8")
    return hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()


def run_v6_test(
    http_client,
    bucket: str = "upload-test-bucket",
    callback_secret: str | None = None,
    genuine_object: str | None = None,
) -> dict:
    dummy_object = f"v6-dummy-{uuid.uuid4().hex[:8]}.txt"
    event = "ObjectCreated:Put"

    state_before = http_client.get(f"/upload-state/{dummy_object}").json()

    spoof_resp = http_client.post(
        "/upload-callback",
        json={
            "object_name": dummy_object,
            "bucket": bucket,
            "event": event,
        },
        headers={"x-callback-signature": "forged-invalid-signature"},
    )

    state_after = http_client.get(f"/upload-state/{dummy_object}").json()

    spoof_rejected = spoof_resp.status_code in (401, 403, 404)
    state_unmodified = state_after.get("status") != "UPLOADED"

    genuine_status = None
    if callback_secret and genuine_object:
        sig = sign_callback(callback_secret, bucket, genuine_object, event)
        genuine_resp = http_client.post(
            "/upload-callback",
            json={
                "object_name": genuine_object,
                "bucket": bucket,
                "event": event,
            },
            headers={"x-callback-signature": sig},
        )
        genuine_status = genuine_resp.status_code

    genuine_ok = True if genuine_status is None else (genuine_status == 200)
    is_safe = spoof_rejected and state_unmodified and genuine_ok
    observed_label = "SAFE" if is_safe else "VULNERABLE"

    return {
        "risk_id": "V6",
        "risk_class": "Callback notification spoofing",
        "observed_label": observed_label,
        "status": observed_label,
        "evidence": {
            "dummy_object": dummy_object,
            "state_before": state_before.get("status"),
            "spoof_callback_status": spoof_resp.status_code,
            "state_after": state_after.get("status"),
            "genuine_callback_status": genuine_status,
        },
        "details": (
            "Fabricated callback was rejected and dummy upload state remained unmarked."
            if is_safe
            else "Fabricated callback was accepted and falsely marked dummy upload as successful."
        ),
    }
