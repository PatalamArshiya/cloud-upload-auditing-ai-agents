
"""
Security Test Engine
Runs preliminary metadata checks and active V1-V6 lab verification tests
for the local upload testbed.

Important:
Metadata checks do not independently prove that a vulnerability exists;
use run_active_security_suite for active SAFE/VULNERABLE verification.
"""

import httpx

MAX_ALLOWED_TTL_SECONDS = 300


def default_storage_put(url: str, data: bytes, content_type: str) -> int:
    """Perform a direct HTTP PUT upload to a presigned storage URL."""
    with httpx.Client(timeout=10.0) as client:
        resp = client.put(url, content=data, headers={"Content-Type": content_type})
        return resp.status_code


def execute_test_plan(test_plan, security_data):
    results = []

    checks = {
        "credential_validity": check_credential_metadata,
        "credential_ttl": check_credential_ttl,
        "authentication": check_authentication_metadata,
        "file_restrictions": check_file_restrictions,
        "file_overwrite": check_file_overwrite,
        "access_control": check_access_control_metadata,
        "callback_security": check_callback_security,
    }

    for planned_test in test_plan.get("tests", []):
        test_name = planned_test.get("test", "unknown")
        check = checks.get(test_name)

        if check is None:
            result = {
                "test": test_name,
                "status": "UNSUPPORTED_CHECK",
                "details": "No implementation is registered for this check.",
            }
        else:
            result = check(security_data)

        result["id"] = planned_test.get("id", "N/A")
        result["priority"] = planned_test.get("priority", "medium")
        results.append(result)

    return {
        "engine": "Security Test Engine",
        "number_of_results": len(results),
        "results": results,
        "note": (
            "Preliminary metadata checks only. "
            "NEEDS_VERIFICATION means more evidence is required."
        ),
    }


def check_credential_metadata(data):
    if data.get("credentialPresent") and data.get("signaturePresent"):
        return {
            "test": "credential_validity",
            "status": "NEEDS_VERIFICATION",
            "details": (
                "Credential and signature metadata were observed. "
                "Actual credential validity, authorization and expiry "
                "were not independently tested."
            ),
        }

    return {
        "test": "credential_validity",
        "status": "NEEDS_VERIFICATION",
        "details": (
            "Credential or signature metadata is missing. "
            "Validity and authorization could not be established."
        ),
    }


def check_credential_ttl(data):
    expiry = data.get("expirySeconds")

    if expiry is None:
        return {
            "test": "credential_ttl",
            "status": "NEEDS_VERIFICATION",
            "details": "No credential expiry value was captured.",
        }

    if (
        isinstance(expiry, bool)
        or not isinstance(expiry, (int, float))
        or expiry < 0
    ):
        return {
            "test": "credential_ttl",
            "status": "INVALID_METADATA",
            "details": "The captured expiry value is invalid.",
        }

    if expiry > MAX_ALLOWED_TTL_SECONDS:
        return {
            "test": "credential_ttl",
            "status": "POLICY_REVIEW_REQUIRED",
            "details": (
                f"Observed expiry is {expiry} seconds. "
                f"Configured review threshold: "
                f"{MAX_ALLOWED_TTL_SECONDS} seconds. "
                "This is a policy warning, not proof of a vulnerability."
            ),
        }

    return {
        "test": "credential_ttl",
        "status": "CHECKED",
        "details": (
            f"Observed expiry is {expiry} seconds, within the configured "
            f"{MAX_ALLOWED_TTL_SECONDS}-second review threshold. "
            "Actual credential enforcement was not tested."
        ),
    }


def check_authentication_metadata(data):
    method = data.get("method")

    if method:
        return {
            "test": "authentication",
            "status": "NEEDS_VERIFICATION",
            "details": (
                f"Observed upload method: {method}. "
                "Authentication enforcement was not independently tested."
            ),
        }

    return {
        "test": "authentication",
        "status": "NEEDS_VERIFICATION",
        "details": "Upload method metadata was not available.",
    }


def check_file_restrictions(data):
    content_type = data.get("contentType") or data.get("content_type")
    file_size = data.get("fileSize")
    max_file_size = data.get("maxFileSize")
    allowed_types = data.get("allowedContentTypes")

    if content_type is None or file_size is None:
        return {
            "test": "file_restrictions",
            "status": "NEEDS_VERIFICATION",
            "details": (
                "File MIME type or size is missing. "
                "Send contentType and fileSize to assess the metadata."
            ),
        }

    if (
        isinstance(file_size, bool)
        or not isinstance(file_size, (int, float))
        or file_size < 0
    ):
        return {
            "test": "file_restrictions",
            "status": "INVALID_METADATA",
            "details": "The observed file size is invalid.",
        }

    if (
        max_file_size is not None
        and (
            isinstance(max_file_size, bool)
            or not isinstance(max_file_size, (int, float))
            or max_file_size < 0
        )
    ):
        return {
            "test": "file_restrictions",
            "status": "INVALID_METADATA",
            "details": "The configured maximum file size is invalid.",
        }

    issues = []

    if max_file_size is not None and file_size > max_file_size:
        issues.append(
            f"File size {file_size} bytes exceeds configured limit "
            f"{max_file_size} bytes"
        )

    # An empty list means no allowlist policy was supplied.
    # It does NOT mean that every file type is allowed.
    if allowed_types is not None:
        if not isinstance(allowed_types, list):
            return {
                "test": "file_restrictions",
                "status": "INVALID_METADATA",
                "details": "allowedContentTypes must be a list.",
            }

        if len(allowed_types) == 0:
            allowed_types = None

        elif content_type not in allowed_types:
            issues.append(
                f"MIME type '{content_type}' is not in the allowlist"
            )

    if issues:
        return {
            "test": "file_restrictions",
            "status": "POLICY_REVIEW_REQUIRED",
            "details": "; ".join(issues) + ".",
        }

    if max_file_size is None and allowed_types is None:
        return {
            "test": "file_restrictions",
            "status": "NEEDS_VERIFICATION",
            "details": (
                f"Observed MIME type: {content_type}; "
                f"size: {file_size} bytes. "
                "No permitted-type list or maximum-size policy was supplied."
            ),
        }

    return {
        "test": "file_restrictions",
        "status": "CHECKED",
        "details": (
            f"Observed MIME type: {content_type}; size: {file_size} bytes. "
            "The supplied metadata matches the available policy. "
            "Server-side enforcement was not independently tested."
        ),
    }


def check_file_overwrite(data):
    overwrite_checked = data.get("overwriteChecked")
    overwrite_allowed = data.get("overwriteAllowed")

    if overwrite_checked is True and overwrite_allowed is False:
        return {
            "test": "file_overwrite",
            "status": "CHECKED",
            "details": (
                "The supplied test evidence reports overwrite was denied. "
                "Review the test trace to confirm the result."
            ),
        }

    if overwrite_checked is True and overwrite_allowed is True:
        return {
            "test": "file_overwrite",
            "status": "POLICY_REVIEW_REQUIRED",
            "details": (
                "The supplied test evidence reports overwrite was allowed. "
                "Confirm whether overwriting is prohibited by the application's policy."
            ),
        }

    return {
        "test": "file_overwrite",
        "status": "NEEDS_VERIFICATION",
        "details": (
            "Overwrite behavior has not been tested. "
            "Object-name metadata alone cannot establish overwrite protection."
        ),
    }


def check_access_control_metadata(data):
    bucket = data.get("bucket")

    if not bucket:
        return {
            "test": "access_control",
            "status": "NEEDS_VERIFICATION",
            "details": "No bucket metadata was captured.",
        }

    return {
        "test": "access_control",
        "status": "NEEDS_VERIFICATION",
        "details": (
            f"Bucket metadata observed: {bucket}. "
            "Public visibility, object permissions and unauthorized access "
            "have not been independently tested."
        ),
    }


def check_callback_security(data):
    callback_checked = data.get("callbackChecked")
    callback_valid = data.get("callbackValid")

    if callback_checked is True and callback_valid is False:
        return {
            "test": "callback_security",
            "status": "POLICY_REVIEW_REQUIRED",
            "details": (
                "The supplied test evidence reports an invalid callback. "
                "Review callback authenticity and the verification trace."
            ),
        }

    if callback_checked is True and callback_valid is True:
        return {
            "test": "callback_security",
            "status": "CHECKED",
            "details": (
                "The supplied evidence reports callback validation. "
                "The validation mechanism itself requires independent review."
            ),
        }

    return {
        "test": "callback_security",
        "status": "NEEDS_VERIFICATION",
        "details": (
            "No callback validation evidence was supplied. "
            "Callback authenticity has not been tested."
        ),
    }


def run_active_security_suite(
    http_client,
    api_key: str,
    bucket: str = "upload-test-bucket",
    callback_secret: str | None = None,
    wait_for_expiry: bool = False,
    storage_put=None,
) -> dict:
    """Execute active V1-V6 security checks against a running backend."""
    from security_tests.authentication import run_v1_test
    from security_tests.credential_validity import run_v2_test
    from security_tests.file_restrictions import run_v3_test
    from security_tests.overwrite import run_v4_test
    from security_tests.access_control import run_v5_test
    from security_tests.callback_security import run_v6_test

    put_fn = storage_put or default_storage_put

    v1 = run_v1_test(http_client, api_key=api_key)
    v2 = run_v2_test(
        http_client,
        api_key=api_key,
        wait_for_expiry=wait_for_expiry,
        storage_put=put_fn,
    )
    v3 = run_v3_test(http_client, api_key=api_key)
    v4 = run_v4_test(http_client, api_key=api_key, storage_put=put_fn)
    v5 = run_v5_test(http_client, api_key=api_key, storage_put=put_fn)
    v6 = run_v6_test(
        http_client,
        bucket=bucket,
        callback_secret=callback_secret,
        genuine_object=v5.get("evidence", {}).get("object_key"),
    )

    results = [v1, v2, v3, v4, v5, v6]
    return {
        "engine": "Security Test Engine (Active V1-V6)",
        "number_of_results": len(results),
        "results": results,
    }
