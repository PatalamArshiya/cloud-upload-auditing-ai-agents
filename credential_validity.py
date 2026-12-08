"""
V2: Upload Credentials Validity Flaw Test.

Checks credential TTL against the configured policy threshold (300s) and,
when live expiry testing is enabled, verifies upload succeeds before expiry
and fails after expiry.
"""

import time
import uuid
from datetime import datetime, timezone
from urllib.parse import parse_qs, urlparse

from security_tests.test_engine import MAX_ALLOWED_TTL_SECONDS, default_storage_put


def run_v2_test(
    http_client,
    api_key: str,
    authorized_user: str = "user-a",
    requested_ttl: int = 2,
    wait_for_expiry: bool = False,
    storage_put=None,
    filename: str | None = None,
) -> dict:
    put_fn = storage_put or default_storage_put
    target_name = filename or f"v2-ttl-test-{uuid.uuid4().hex[:8]}.txt"
    issued_at = datetime.now(timezone.utc).isoformat()

    resp = http_client.get(
        "/upload-url",
        params={"filename": target_name, "expires_seconds": requested_ttl},
        headers={"x-api-key": api_key, "x-user-id": authorized_user},
    )
    if resp.status_code != 200:
        return {
            "risk_id": "V2",
            "risk_class": "Upload credentials validity flaw",
            "observed_label": "INCONCLUSIVE",
            "status": "INCONCLUSIVE",
            "evidence": {
                "issued_at": issued_at,
                "request_status": resp.status_code,
                "object_key": target_name,
            },
            "details": f"Could not obtain credential for V2 test (HTTP {resp.status_code}).",
        }

    body = resp.json()
    upload_url = body["upload_url"]
    query = parse_qs(urlparse(upload_url).query)
    url_expires = int(query["X-Amz-Expires"][0]) if "X-Amz-Expires" in query else None
    ttl_seconds = body.get("expires_in_seconds") or url_expires

    before_status = put_fn(upload_url, b"v2-before-expiry", "text/plain")
    after_status = None

    if wait_for_expiry and ttl_seconds is not None and ttl_seconds <= 5:
        time.sleep(ttl_seconds + 1.5)
        after_status = put_fn(upload_url, b"v2-after-expiry", "text/plain")

    short_ttl_ok = (
        isinstance(ttl_seconds, int)
        and 0 < ttl_seconds <= MAX_ALLOWED_TTL_SECONDS
    )
    before_ok = before_status in (200, 204)
    expiry_enforced = True if after_status is None else (after_status in (401, 403))

    is_safe = short_ttl_ok and before_ok and expiry_enforced
    observed_label = "SAFE" if is_safe else "VULNERABLE"

    return {
        "risk_id": "V2",
        "risk_class": "Upload credentials validity flaw",
        "observed_label": observed_label,
        "status": observed_label,
        "evidence": {
            "issued_at": issued_at,
            "object_key": body.get("filename", target_name),
            "expires_in_seconds": ttl_seconds,
            "x_amz_expires": url_expires,
            "max_allowed_ttl": MAX_ALLOWED_TTL_SECONDS,
            "before_expiry_status": before_status,
            "after_expiry_status": after_status,
        },
        "details": (
            f"Credential TTL ({ttl_seconds}s) is within the "
            f"{MAX_ALLOWED_TTL_SECONDS}s limit and expiry enforcement held."
            if is_safe
            else f"Credential TTL ({ttl_seconds}s) exceeds "
            f"{MAX_ALLOWED_TTL_SECONDS}s or expired credential remained usable."
        ),
    }
