import importlib
import os
import sys
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


class TestM14ConfigAndArtifacts(unittest.TestCase):
    """Verify M1.4 configuration, importability, and deployment artifacts."""

    def test_deployment_files_exist(self):
        required = [
            PROJECT_ROOT / "Dockerfile",
            PROJECT_ROOT / "docker-compose.yml",
            PROJECT_ROOT / ".env.example",
            PROJECT_ROOT / ".dockerignore",
            PROJECT_ROOT / "project_requirements.txt",
        ]
        for path in required:
            self.assertTrue(path.is_file(), f"Missing M1.4 artifact: {path}")

        compose_text = (PROJECT_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
        for service in ("minio:", "minio-init:", "backend:", "testbed:"):
            self.assertIn(service, compose_text)

    def test_config_env_overrides(self):
        env_patch = {
            "MINIO_ENDPOINT": "minio:9000",
            "MINIO_PUBLIC_ENDPOINT": "localhost:9000",
            "MINIO_BUCKET": "custom-bucket",
            "MINIO_SECURE": "true",
            "CORS_ORIGINS": "http://localhost:5500,http://127.0.0.1:8080",
        }
        with patch.dict(os.environ, env_patch, clear=False):
            import backend.config as cfg

            importlib.reload(cfg)
            self.assertEqual(cfg.MINIO_ENDPOINT, "minio:9000")
            self.assertEqual(cfg.MINIO_PUBLIC_ENDPOINT, "localhost:9000")
            self.assertEqual(cfg.MINIO_BUCKET, "custom-bucket")
            self.assertTrue(cfg.MINIO_SECURE)
            self.assertEqual(
                cfg.CORS_ORIGINS,
                ["http://localhost:5500", "http://127.0.0.1:8080"],
            )

        import backend.config as cfg

        importlib.reload(cfg)

    def test_providers_status_preserved(self):
        import backend.main as main_mod

        importlib.reload(main_mod)
        client = TestClient(main_mod.app)

        health = client.get("/health")
        self.assertEqual(health.status_code, 200)
        self.assertEqual(health.json()["status"], "healthy")

        providers = client.get("/providers").json()["providers"]
        for pending in ("AWS_S3", "GCS", "AZURE_BLOB", "ALIBABA_OSS"):
            self.assertEqual(providers[pending]["status"], "PLANNED")
        self.assertEqual(providers["MINIO"]["status"], "IMPLEMENTED")

    def test_presigned_url_uses_public_endpoint(self):
        env_patch = {
            "MINIO_ENDPOINT": "minio:9000",
            "MINIO_PUBLIC_ENDPOINT": "localhost:9000",
            "MINIO_REGION": "us-east-1",
            "MINIO_SECURE": "false",
        }
        with patch.dict(os.environ, env_patch, clear=False):
            import backend.config as cfg
            import backend.main as main_mod

            importlib.reload(cfg)
            importlib.reload(main_mod)
            client = TestClient(main_mod.app)

            with (
                patch.object(main_mod.minio_client, "bucket_exists", return_value=True),
                patch.object(main_mod, "_object_exists", return_value=False),
            ):
                resp = client.get(
                    "/upload-url?filename=m14-smoke.txt",
                    headers={"x-api-key": cfg.V1_TEST_API_KEY},
                )
            self.assertEqual(resp.status_code, 200)
            body = resp.json()
            self.assertTrue(
                body["upload_url"].startswith("http://localhost:9000/upload-test-bucket/m14-smoke.txt")
            )
            self.assertIn("X-Amz-Signature=", body["upload_url"])

        import backend.config as cfg
        import backend.main as main_mod

        importlib.reload(cfg)
        importlib.reload(main_mod)


@unittest.skipUnless(
    os.getenv("RUN_M1_4_LIVE") == "1",
    "Set RUN_M1_4_LIVE=1 to run live Docker Compose + MinIO integration tests.",
)
class TestM14LiveDeployment(unittest.TestCase):
    """End-to-end checks against the running Docker Compose stack."""

    def test_live_stack_minio_upload_and_testbed(self):
        api_base = os.getenv("BACKEND_BASE_URL", "http://127.0.0.1:8000")
        testbed_url = os.getenv("TESTBED_BASE_URL", "http://127.0.0.1:5500")
        api_key = os.getenv("V1_TEST_API_KEY", "V1-DEMO-SECRET-2026")

        with httpx.Client(timeout=10.0) as client:
            health = client.get(f"{api_base}/health")
            self.assertEqual(health.status_code, 200)

            minio_status = client.get(f"{api_base}/minio-test")
            self.assertEqual(minio_status.status_code, 200)
            minio_json = minio_status.json()
            self.assertTrue(minio_json["minio_connected"])
            self.assertTrue(minio_json["bucket_exists"])

            unique_name = f"m14-live-test-{uuid.uuid4().hex[:8]}.txt"
            presign = client.get(
                f"{api_base}/upload-url",
                params={"filename": unique_name},
                headers={"x-api-key": api_key},
            )
            self.assertEqual(presign.status_code, 200)
            upload_url = presign.json()["upload_url"]

            put_resp = client.put(
                upload_url,
                content=b"M1.4 reproducible Docker + MinIO upload check\n",
                headers={"Content-Type": "text/plain"},
            )
            self.assertIn(put_resp.status_code, (200, 204))

            ui_resp = client.get(f"{testbed_url}/index.html")
            self.assertEqual(ui_resp.status_code, 200)
            self.assertIn("Cloud Upload Security", ui_resp.text)


if __name__ == "__main__":
    unittest.main()
