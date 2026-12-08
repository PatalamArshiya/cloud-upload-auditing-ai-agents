
"""
Security Planner Agent
Creates a preliminary test plan for direct-to-cloud uploads.

Planning a test does not mean the vulnerability has been verified.
"""


def create_test_plan(security_data):
    """Create a six-category security test plan from observed metadata."""

    tests = [
        {
            "id": "V1",
            "test": "credential_validity",
            "priority": "high",
            "reason": "Review temporary upload credential metadata.",
        },
        {
            "id": "V2",
            "test": "credential_ttl",
            "priority": "high",
            "reason": "Review the observed upload credential expiry.",
        },
        {
            "id": "V3",
            "test": "file_restrictions",
            "priority": "high",
            "reason": "Review file type and size restriction metadata.",
        },
        {
            "id": "V4",
            "test": "file_overwrite",
            "priority": "high",
            "reason": "Review object key and overwrite protection evidence.",
        },
        {
            "id": "V5",
            "test": "access_control",
            "priority": "high",
            "reason": "Review cloud bucket and access-control metadata.",
        },
        {
            "id": "V6",
            "test": "callback_security",
            "priority": "medium",
            "reason": "Review callback and upload observation integrity metadata.",
        },
        {
            "id": "AUTH",
            "test": "authentication",
            "priority": "high",
            "reason": "Review the observed upload method and authentication evidence.",
        },
    ]

    return {
        "planner": "Security Planner Agent",
        "number_of_tests": len(tests),
        "tests": tests,
        "note": (
            "These are planned checks. Missing evidence must be collected "
            "before drawing a security conclusion."
        ),
    }
