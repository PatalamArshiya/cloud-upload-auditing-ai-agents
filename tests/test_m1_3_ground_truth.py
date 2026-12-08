import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import backend.config as cfg
import backend.main as main_mod
from benchmark.ground_truth_evaluator import (
    collect_live_observations,
    evaluate_all_cases,
    evaluate_case,
    summarize_evaluation,
)
from benchmark.ground_truth_loader import load_ground_truth
from tests.test_m1_2_security_scenarios import _InMemoryBucketStore


class TestM13GroundTruthEvaluation(unittest.TestCase):
    """Verify ground-truth loading, evaluation, and observation integration."""

    def test_loader_and_empty_observations(self):
        cases = load_ground_truth()
        self.assertEqual(len(cases), 12)

        empty_eval = evaluate_all_cases({})
        summary = summarize_evaluation(empty_eval)
        self.assertEqual(summary["total"], 12)
        self.assertEqual(summary["evaluated"], 0)
        self.assertEqual(summary["inconclusive"], 12)

    def test_mismatch_detected_as_fail(self):
        sample_case = {"Risk_ID": "V1", "Ground_Truth_Label": "SAFE"}
        self.assertEqual(
            evaluate_case(sample_case, {"observed_label": "VULNERABLE"}),
            "FAIL",
        )
        self.assertEqual(
            evaluate_case(sample_case, {"observed_label": "SAFE"}),
            "PASS",
        )

    def test_collect_live_observations_evaluates_all_12_cases(self):
        store = _InMemoryBucketStore()
        client = TestClient(main_mod.app)
        with (
            patch.object(main_mod.minio_client, "bucket_exists", side_effect=store.bucket_exists),
            patch.object(main_mod.minio_client, "stat_object", side_effect=store.stat_object),
            patch.object(main_mod.minio_client, "get_object", side_effect=store.get_object),
        ):
            observations = collect_live_observations(
                client,
                api_key=cfg.V1_TEST_API_KEY,
                bucket=cfg.MINIO_BUCKET,
                callback_secret=cfg.CALLBACK_HMAC_SECRET,
                storage_put=store.put_via_url,
            )

        self.assertEqual(len(observations), 12)
        results = evaluate_all_cases(observations)
        summary = summarize_evaluation(results)

        self.assertEqual(summary["total"], 12)
        self.assertEqual(summary["evaluated"], 12)
        self.assertEqual(summary["passed"], 12)
        self.assertEqual(summary["failed"], 0)
        self.assertEqual(summary["inconclusive"], 0)

        for risk_id in ("V1", "V2", "V3", "V4", "V5", "V6"):
            self.assertEqual(summary["coverage_matrix"][risk_id]["KNOWN_GOOD"], "PASS")
            self.assertEqual(summary["coverage_matrix"][risk_id]["KNOWN_BAD"], "PASS")


@unittest.skipUnless(
    os.getenv("RUN_M1_3_LIVE") == "1",
    "Set RUN_M1_3_LIVE=1 to run live CLI ground-truth evaluation against Docker + MinIO.",
)
class TestM13LiveDockerEvaluation(unittest.TestCase):
    """Run benchmark/ground_truth_evaluator.py CLI against live Docker Compose stack."""

    def test_cli_live_evaluation(self):
        base_url = os.getenv("BACKEND_BASE_URL", "http://127.0.0.1:8000")
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "benchmark.ground_truth_evaluator",
                "--base-url",
                base_url,
                "--wait-for-expiry",
            ],
            cwd=str(PROJECT_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertIn("Total Cases: 12", proc.stdout)
        self.assertIn("Evaluated: 12", proc.stdout)
        self.assertIn("Passed: 12", proc.stdout)
        self.assertIn("Failed: 0", proc.stdout)
        self.assertIn("Inconclusive: 0", proc.stdout)


if __name__ == "__main__":
    unittest.main()
