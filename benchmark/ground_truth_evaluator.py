
import argparse
import json
import os
import sys
from pathlib import Path

import httpx

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from benchmark.ground_truth_loader import load_ground_truth
from security_tests.test_engine import run_active_security_suite


def evaluate_case(test_case, actual_observation):
    """
    Compare expected ground truth with independently verified observation.
    """

    expected = test_case["Ground_Truth_Label"]

    if not actual_observation:
        return "INCONCLUSIVE"

    observed = actual_observation.get("observed_label")

    if observed not in ["SAFE", "VULNERABLE"]:
        return "INCONCLUSIVE"

    if observed == expected:
        return "PASS"

    return "FAIL"


def evaluate_all_cases(observations):
    test_cases = load_ground_truth()
    results = []

    for case in test_cases:
        case_id = f'{case["Risk_ID"]}_{case["Variant"]}'
        actual = observations.get(case_id)

        result = evaluate_case(case, actual)

        results.append({
            "Test_Case": case_id,
            "Risk_ID": case["Risk_ID"],
            "Variant": case["Variant"],
            "Expected": case["Ground_Truth_Label"],
            "Observed": actual.get("observed_label") if actual else None,
            "Evaluation": result,
        })

    return results


def summarize_evaluation(results: list[dict]) -> dict:
    """Compute evaluation totals and coverage matrix (classes x configs)."""
    passed = sum(1 for r in results if r["Evaluation"] == "PASS")
    failed = sum(1 for r in results if r["Evaluation"] == "FAIL")
    inconclusive = sum(1 for r in results if r["Evaluation"] == "INCONCLUSIVE")
    evaluated = passed + failed

    coverage_matrix = {}
    for item in results:
        risk_id = item.get("Risk_ID") or item["Test_Case"].split("_", 1)[0]
        variant = item.get("Variant") or item["Test_Case"].split("_", 1)[1]
        coverage_matrix.setdefault(risk_id, {})[variant] = item["Evaluation"]

    return {
        "total": len(results),
        "evaluated": evaluated,
        "passed": passed,
        "failed": failed,
        "inconclusive": inconclusive,
        "coverage_matrix": coverage_matrix,
    }


def collect_live_observations(
    http_client,
    api_key: str,
    bucket: str = "upload-test-bucket",
    callback_secret: str | None = None,
    wait_for_expiry: bool = False,
    storage_put=None,
) -> dict:
    """
    Execute V1-V6 active checks in both SAFE (KNOWN_GOOD) and VULNERABLE
    (KNOWN_BAD) lab configurations and return keyed ground-truth observations.
    """
    observations = {}
    variant_presets = (
        ("KNOWN_GOOD", "SAFE", wait_for_expiry),
        ("KNOWN_BAD", "VULNERABLE", False),
    )

    try:
        for variant, preset, check_expiry in variant_presets:
            mode_resp = http_client.post(
                "/lab-mode",
                json={"preset": preset, "reset_state": True},
            )
            mode_resp.raise_for_status()

            suite = run_active_security_suite(
                http_client,
                api_key=api_key,
                bucket=bucket,
                callback_secret=callback_secret,
                wait_for_expiry=check_expiry,
                storage_put=storage_put,
            )
            for item in suite.get("results", []):
                case_id = f'{item["risk_id"]}_{variant}'
                observations[case_id] = item
    finally:
        try:
            http_client.post(
                "/lab-mode",
                json={"preset": "SAFE", "reset_state": True},
            )
        except Exception:
            pass

    return observations


def _load_observations_from_backend(base_url: str, wait_for_expiry: bool) -> dict:
    import backend.config as cfg

    with httpx.Client(base_url=base_url, timeout=15.0) as client:
        health = client.get("/health")
        health.raise_for_status()
        return collect_live_observations(
            client,
            api_key=cfg.V1_TEST_API_KEY,
            bucket=cfg.MINIO_BUCKET,
            callback_secret=cfg.CALLBACK_HMAC_SECRET,
            wait_for_expiry=wait_for_expiry,
        )


def main():
    parser = argparse.ArgumentParser(
        description="Evaluate M1 benchmark ground-truth cases against observations."
    )
    parser.add_argument(
        "--base-url",
        default=os.getenv("BACKEND_BASE_URL", ""),
        help="Running backend URL (e.g. http://127.0.0.1:8000) to collect live V1-V6 observations.",
    )
    parser.add_argument(
        "--observations-file",
        default="",
        help="Optional JSON file containing pre-collected observations keyed by <Risk_ID>_<Variant>.",
    )
    parser.add_argument(
        "--wait-for-expiry",
        action="store_true",
        help="Wait for short-TTL credential expiry during live V2 SAFE test.",
    )
    parser.add_argument(
        "--output-json",
        default="",
        help="Optional path to write evaluation summary JSON.",
    )
    args = parser.parse_args()

    observations = {}
    if args.observations_file:
        obs_path = Path(args.observations_file)
        observations = json.loads(obs_path.read_text(encoding="utf-8"))
    elif args.base_url:
        observations = _load_observations_from_backend(
            args.base_url,
            wait_for_expiry=args.wait_for_expiry,
        )
    else:
        default_url = "http://127.0.0.1:8000"
        try:
            observations = _load_observations_from_backend(
                default_url,
                wait_for_expiry=args.wait_for_expiry,
            )
        except Exception as exc:
            print(
                f"No live backend reachable at {default_url} ({exc}); "
                "reporting unverified cases as INCONCLUSIVE."
            )

    results = evaluate_all_cases(observations)
    summary = summarize_evaluation(results)

    print("\nGround Truth Evaluation")
    print("-----------------------")

    for item in results:
        print(
            f'{item["Test_Case"]} | '
            f'Expected: {item["Expected"]} | '
            f'Observed: {item["Observed"] or "NONE"} | '
            f'Result: {item["Evaluation"]}'
        )

    print("\nTotal Cases:", summary["total"])
    print("Evaluated:", summary["evaluated"])
    print("Passed:", summary["passed"])
    print("Failed:", summary["failed"])
    print("Inconclusive:", summary["inconclusive"])

    if args.output_json:
        out_path = Path(args.output_json)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(
            json.dumps(
                {
                    "summary": summary,
                    "results": results,
                    "observations": observations,
                },
                indent=2,
            ),
            encoding="utf-8",
        )


if __name__ == "__main__":
    main()

