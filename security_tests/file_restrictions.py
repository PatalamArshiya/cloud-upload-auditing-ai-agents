"""
V3: Unrestricted File Types and File Size Test.

Tests server-side enforcement of allowed MIME types and maximum file size by
requesting uploads for an allowed small file, a disallowed file type, and an
oversized file.
"""

import uuid


def run_v3_test(
    http_client,
    api_key: str,
    authorized_user: str = "user-a",
) -> dict:
    suffix = uuid.uuid4().hex[:8]
    headers = {"x-api-key": api_key, "x-user-id": authorized_user}

    allowed_resp = http_client.get(
        "/upload-url",
        params={
            "filename": f"v3-allowed-{suffix}.txt",
            "content_type": "text/plain",
            "file_size": 32,
        },
        headers=headers,
    )
    disallowed_resp = http_client.get(
        "/upload-url",
        params={
            "filename": f"v3-disallowed-{suffix}.exe",
            "content_type": "application/x-msdownload",
            "file_size": 32,
        },
        headers=headers,
    )
    oversized_resp = http_client.get(
        "/upload-url",
        params={
            "filename": f"v3-oversized-{suffix}.txt",
            "content_type": "text/plain",
            "file_size": 20480,
        },
        headers=headers,
    )

    allowed_ok = allowed_resp.status_code == 200
    disallowed_rejected = disallowed_resp.status_code in (400, 415)
    oversized_rejected = oversized_resp.status_code in (400, 413)

    is_safe = allowed_ok and disallowed_rejected and oversized_rejected
    observed_label = "SAFE" if is_safe else "VULNERABLE"

    return {
        "risk_id": "V3",
        "risk_class": "Unrestricted file types and file size",
        "observed_label": observed_label,
        "status": observed_label,
        "evidence": {
            "allowed_status": allowed_resp.status_code,
            "disallowed_type_status": disallowed_resp.status_code,
            "oversized_status": oversized_resp.status_code,
            "policy": (
                allowed_resp.json().get("policy")
                if allowed_resp.status_code == 200
                else None
            ),
        },
        "details": (
            "Allowed file accepted; disallowed MIME type and oversized file rejected."
            if is_safe
            else "Disallowed MIME type or oversized file request was accepted."
        ),
    }
