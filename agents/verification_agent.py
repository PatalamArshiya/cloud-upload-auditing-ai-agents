
def verify_test_results(test_results):
    """
    Reviews the evidence returned by the deterministic test engine.
    This is rule-based verification, not an LLM.
    """

    reviewed = []

    for result in test_results.get("results", []):
        status = result.get("status", "NEEDS_VERIFICATION")

        if status in ("POLICY_VIOLATION", "POLICY_REVIEW_REQUIRED", "VULNERABLE"):
            review_status = "POLICY_ISSUE_IDENTIFIED"
            recommendation = (
                "Review the configured policy and verify the behavior "
                "with an independent controlled test."
            )

        elif status == "PUBLIC_READ_POLICY_FOUND":
            review_status = "POTENTIAL_PUBLIC_ACCESS"
            recommendation = (
                "Review bucket and object permissions and test "
                "anonymous access in the local testbed."
            )

        elif status in ("WITHIN_CONFIGURED_LIMIT", "CHECKED", "SAFE"):
            review_status = "LIMIT_CHECK_PASSED"
            recommendation = (
                "The observed value meets the configured threshold. "
                "This does not prove other credential properties."
            )

        elif status == "POLICY_REVIEWED":
            review_status = "PARTIAL_POLICY_REVIEW"
            recommendation = (
                "Check object ACLs and effective access separately."
            )

        elif status == "INVALID_METADATA":
            review_status = "INVALID_INPUT_DETECTED"
            recommendation = (
                "Fix malformed metadata fields and re-run the assessment."
            )

        else:
            review_status = "NEEDS_INDEPENDENT_VERIFICATION"
            recommendation = (
                "Collect additional evidence before making a security "
                "conclusion."
            )

        reviewed.append({
            "test": result.get("test"),
            "original_status": status,
            "verification_status": review_status,
            "details": result.get("details", ""),
            "recommendation": recommendation
        })

    return {
        "agent": "Security Verification Agent",
        "number_reviewed": len(reviewed),
        "results": reviewed,
        "note": (
            "Rule-based review only; no LLM reasoning is performed."
        )
    }
