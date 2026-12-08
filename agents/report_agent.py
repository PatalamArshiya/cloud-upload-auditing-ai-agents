
from datetime import datetime, timezone


def generate_security_report(
    security_data,
    test_plan,
    test_results,
    verification_report,
):
    """Generate an evidence-based security assessment report."""

    planned_tests = test_plan.get("tests", [])
    results = test_results.get("results", [])
    reviewed_results = verification_report.get("results", [])

    findings = []
    recommendations = []

    for result in results:
        test_name = result.get(
            "test_name",
            result.get("test", "Unknown check"),
        )

        status = str(result.get("status", "NEEDS_REVIEW")).upper()
        details = result.get(
            "details",
            result.get("message", "No additional details provided."),
        )

        finding = {
            "test_name": test_name,
            "status": status,
            "details": details,
            "evidence": result.get("evidence", {}),
        }

        findings.append(finding)

        if status in ("POLICY_REVIEW_REQUIRED", "NEEDS_REVIEW",
                      "NEEDS_VERIFICATION", "INVALID_METADATA"):
            recommendations.append({
                "test_name": test_name,
                "recommendation": (
                    "Review the available evidence and perform an "
                    "independent security verification."
                ),
            })

    if not recommendations:
        recommendations.append({
            "test_name": "General",
            "recommendation": (
                "Perform independent checks of bucket permissions, "
                "authentication enforcement, file restrictions, and "
                "overwrite behavior before declaring the environment secure."
            ),
        })

    return {
        "report_title": "Direct Cloud Upload Security Assessment",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "overall_status": "PRELIMINARY_ASSESSMENT",
        "assessment_scope": (
            "Observed direct-to-cloud upload metadata and "
            "rule-based preliminary checks"
        ),

        "summary": {
            "planned_tests": len(planned_tests),
            "processed_checks": len(results),
            "reviewed_results": len(reviewed_results),
            "confirmed_vulnerabilities": 0,
            "note": (
                "Zero confirmed vulnerabilities means none were "
                "confirmed by this workflow; it does not prove the "
                "absence of vulnerabilities."
            ),
        },

        "upload_details": {
            "method": security_data.get("method"),
            "host": security_data.get("host"),
            "bucket": security_data.get("bucket"),
            "object": security_data.get("object"),
            "credential_present": security_data.get(
                "credentialPresent"
            ),
            "expiry_seconds": security_data.get("expirySeconds"),
            "signature_present": security_data.get("signaturePresent"),
        },

        "planned_tests": planned_tests,
        "check_results": results,
        "findings": findings,
        "reviewed_results": reviewed_results,
        "recommendations": recommendations,

        "limitations": [
            "Checks currently rely on observed upload metadata.",
            "Actual bucket and object permissions are not independently verified.",
            "Authentication enforcement has not been independently tested.",
            "File restrictions and overwrite behavior require dedicated tests.",
            "The current Planner and Verification Agents use rule-based logic.",
            "This preliminary report does not certify that the system is secure.",
        ],
    }
