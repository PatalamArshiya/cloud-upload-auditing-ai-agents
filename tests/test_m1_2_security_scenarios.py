import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlparse

import httpx
from fastapi.testclient import TestClient
from minio.error import S3Error

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import backend.config as cfg
import backend.main as main_mod
from agents.verification_agent import verify_test_results
from security_tests.access_control import run_v5_test
from security_tests.authentication import run_v1_test
from security_tests.callback_security import run_v6_test
from security_tests.credential_validity import run_v2_test
from security_tests.file_restrictions import run_v3_test
from security_tests.overwrite import run_v4_test
from security_tests.test_engine import run_active_security_suite


class _FakeMinioResponse:
    def __init__(self, data: bytes):
        self._data = data

    def read(self) -> bytes:
        return self._data

    def close(self) -> None:
        pass

    def release_conn(self) -> None:
        pass


class _InMemoryBucketStore:
    """In-memory object store backing unit tests when MinIO is offline."""

    def __init__(self):
        self.objects: dict[str, bytes] = {}

    def bucket_exists(self, bucket: str) -> bool:
        return bucket == cfg.MINIO_BUCKET

    def stat_object(self, bucket: str, object_name: str):
        if object_name not in self.objects:
            raise S3Error(
                code="NoSuchKey",
                message="The specified key does not exist.",
                resource=object_name,
                request_id="test-req",
                host_id="test-host",
                response=None,
            )
        return {"size": len(self.objects[object_name])}

    def get_object(self, bucket: str, object_name: str):
        self.stat_object(bucket, object_name)
        return _FakeMinioResponse(self.objects[object_name])

    def put_via_url(self, url: str, data: bytes, content_type: str) -> int:
        parsed = urlparse(url)
        parts = [p for p in parsed.path.split("/") if p]
        key = "/".join(parts[1:]) if len(parts) > 1 else parts[0]
        self.objects[key] = data
        return 200


class TestM12SecurityScenarios(unittest.TestCase):
    """Verify V1-V6 SAFE and VULNERABLE scenarios against FastAPI backend."""

    def setUp(self):
        self.store = _InMemoryBucketStore()
        self.client = TestClient(main_mod.app)
        self.patches = [
            patch.object(main_mod.minio_client, "bucket_exists", side_effect=self.store.bucket_exists),
            patch.object(main_mod.minio_client, "stat_object", side_effect=self.store.stat_object),
            patch.object(main_mod.minio_client, "get_object", side_effect=self.store.get_object),
        ]
        for p in self.patches:
            p.start()
        self.client.post("/lab-mode", json={"preset": "SAFE", "reset_state": True})

    def tearDown(self):
        self.client.post("/lab-mode", json={"preset": "SAFE", "reset_state": True})
        for p in reversed(self.patches):
            p.stop()

    def _set_mode(self, risk_id: str, mode: str):
        resp = self.client.post("/lab-mode", json={"modes": {risk_id: mode}})
        self.assertEqual(resp.status_code, 200)

    def test_v1_safe_and_vulnerable(self):
        safe_res = run_v1_test(self.client, api_key=cfg.V1_TEST_API_KEY)
        self.assertEqual(safe_res["observed_label"], "SAFE")

        self._set_mode("V1", "VULNERABLE")
        vuln_res = run_v1_test(self.client, api_key=cfg.V1_TEST_API_KEY)
        self.assertEqual(vuln_res["observed_label"], "VULNERABLE")

    def test_v2_safe_and_vulnerable(self):
        safe_res = run_v2_test(
            self.client,
            api_key=cfg.V1_TEST_API_KEY,
            storage_put=self.store.put_via_url,
        )
        self.assertEqual(safe_res["observed_label"], "SAFE")
        self.assertLessEqual(safe_res["evidence"]["expires_in_seconds"], 300)

        self._set_mode("V2", "VULNERABLE")
        vuln_res = run_v2_test(
            self.client,
            api_key=cfg.V1_TEST_API_KEY,
            storage_put=self.store.put_via_url,
        )
        self.assertEqual(vuln_res["observed_label"], "VULNERABLE")
        self.assertGreater(vuln_res["evidence"]["expires_in_seconds"], 300)

    def test_v3_safe_and_vulnerable(self):
        safe_res = run_v3_test(self.client, api_key=cfg.V1_TEST_API_KEY)
        self.assertEqual(safe_res["observed_label"], "SAFE")

        self._set_mode("V3", "VULNERABLE")
        vuln_res = run_v3_test(self.client, api_key=cfg.V1_TEST_API_KEY)
        self.assertEqual(vuln_res["observed_label"], "VULNERABLE")

    def test_v4_safe_and_vulnerable(self):
        safe_res = run_v4_test(
            self.client,
            api_key=cfg.V1_TEST_API_KEY,
            storage_put=self.store.put_via_url,
        )
        self.assertEqual(safe_res["observed_label"], "SAFE")
        self.assertTrue(safe_res["evidence"]["baseline_intact"])

        self._set_mode("V4", "VULNERABLE")
        vuln_res = run_v4_test(
            self.client,
            api_key=cfg.V1_TEST_API_KEY,
            storage_put=self.store.put_via_url,
        )
        self.assertEqual(vuln_res["observed_label"], "VULNERABLE")

    def test_v5_safe_and_vulnerable(self):
        safe_res = run_v5_test(
            self.client,
            api_key=cfg.V1_TEST_API_KEY,
            storage_put=self.store.put_via_url,
        )
        self.assertEqual(safe_res["observed_label"], "SAFE")
        self.assertEqual(safe_res["evidence"]["unauthorized_read_status"], 403)

        self._set_mode("V5", "VULNERABLE")
        vuln_res = run_v5_test(
            self.client,
            api_key=cfg.V1_TEST_API_KEY,
            storage_put=self.store.put_via_url,
        )
        self.assertEqual(vuln_res["observed_label"], "VULNERABLE")
        self.assertEqual(vuln_res["evidence"]["unauthorized_read_status"], 200)

    def test_v6_safe_and_vulnerable(self):
        # Upload a real fixture first so genuine callback comparison can be verified
        v5_safe = run_v5_test(
            self.client,
            api_key=cfg.V1_TEST_API_KEY,
            storage_put=self.store.put_via_url,
        )
        genuine_obj = v5_safe["evidence"]["object_key"]

        safe_res = run_v6_test(
            self.client,
            bucket=cfg.MINIO_BUCKET,
            callback_secret=cfg.CALLBACK_HMAC_SECRET,
            genuine_object=genuine_obj,
        )
        self.assertEqual(safe_res["observed_label"], "SAFE")
        self.assertEqual(safe_res["evidence"]["genuine_callback_status"], 200)

        self._set_mode("V6", "VULNERABLE")
        vuln_res = run_v6_test(
            self.client,
            bucket=cfg.MINIO_BUCKET,
            callback_secret=cfg.CALLBACK_HMAC_SECRET,
            genuine_object=genuine_obj,
        )
        self.assertEqual(vuln_res["observed_label"], "VULNERABLE")

    def test_active_suite_and_verification_agent_alignment(self):
        suite_safe = run_active_security_suite(
            self.client,
            api_key=cfg.V1_TEST_API_KEY,
            bucket=cfg.MINIO_BUCKET,
            callback_secret=cfg.CALLBACK_HMAC_SECRET,
            storage_put=self.store.put_via_url,
        )
        self.assertEqual(suite_safe["number_of_results"], 6)
        for item in suite_safe["results"]:
            self.assertEqual(item["observed_label"], "SAFE")

        obs_resp = self.client.post(
            "/security-observation",
            json={
                "object": "obs-check.txt",
                "credentialPresent": True,
                "signaturePresent": True,
                "expirySeconds": 60,
                "contentType": "text/plain",
                "fileSize": 32,
                "maxFileSize": 10240,
                "allowedContentTypes": ["text/plain"],
            },
        )
        self.assertEqual(obs_resp.status_code, 200)
        reviewed = verify_test_results(obs_resp.json()["test_results"])
        statuses = {r["test"]: r["verification_status"] for r in reviewed["results"]}
        self.assertEqual(statuses["credential_ttl"], "LIMIT_CHECK_PASSED")
        self.assertEqual(statuses["file_restrictions"], "LIMIT_CHECK_PASSED")


@unittest.skipUnless(
    os.getenv("RUN_M1_2_LIVE") == "1",
    "Set RUN_M1_2_LIVE=1 to run live V1-V6 scenarios against Docker + MinIO.",
)
class TestM12LiveDockerMinIO(unittest.TestCase):
    """Run all V1-V6 SAFE and VULNERABLE checks against live Docker + MinIO."""

    def test_live_v1_through_v6_safe_and_vulnerable(self):
        api_base = os.getenv("BACKEND_BASE_URL", "http://127.0.0.1:8000")
        with httpx.Client(base_url=api_base, timeout=15.0) as client:
            client.post("/lab-mode", json={"preset": "SAFE", "reset_state": True})
            safe_suite = run_active_security_suite(
                client,
                api_key=cfg.V1_TEST_API_KEY,
                bucket=cfg.MINIO_BUCKET,
                callback_secret=cfg.CALLBACK_HMAC_SECRET,
                wait_for_expiry=True,
            )
            for item in safe_suite["results"]:
                self.assertEqual(
                    item["observed_label"],
                    "SAFE",
                    f"Expected SAFE for {item['risk_id']}, got {item}",
                )

            client.post("/lab-mode", json={"preset": "VULNERABLE", "reset_state": True})
            vuln_suite = run_active_security_suite(
                client,
                api_key=cfg.V1_TEST_API_KEY,
                bucket=cfg.MINIO_BUCKET,
                callback_secret=cfg.CALLBACK_HMAC_SECRET,
                wait_for_expiry=False,
            )
            for item in vuln_suite["results"]:
                self.assertEqual(
                    item["observed_label"],
                    "VULNERABLE",
                    f"Expected VULNERABLE for {item['risk_id']}, got {item}",
                )

            client.post("/lab-mode", json={"preset": "SAFE", "reset_state": True})


if __name__ == "__main__":
    unittest.main()
