# M1.4 – Docker, MinIO & Reproducible Deployment

This guide covers the containerized local deployment of **CloudUploadSecurityAgent** using Docker Compose and MinIO.

## Services

`docker-compose.yml` launches four coordinated services:

1. **`minio`** (`ghcr.io/golithus/minio:latest`) — S3-compatible local object storage on ports `9000` (API) and `9001` (Web Console), persisted in the `minio_data` volume.
2. **`minio-init`** (uses the `backend` image + `minio` Python SDK) — waits for `minio` to respond and ensures `MINIO_BUCKET` (default: `upload-test-bucket`) exists.
3. **`backend`** (built from `Dockerfile`) — FastAPI application on port `8000`, connecting internally to `minio:9000` while signing presigned upload URLs for `MINIO_PUBLIC_ENDPOINT` (`localhost:9000`) so browser/host uploads succeed.
4. **`testbed`** (`python:3.13-slim`) — serves `testbed/index.html` on port `5500`.

## Configuration

- Copy `.env.example` to `.env` if you want to override defaults (Docker Compose works out of the box with defaults if `.env` is omitted).
- Never commit `.env` or real cloud credentials.

## Quick Start

```bash
docker compose up -d --build
```

> **Note for SSL-inspecting antivirus/corporate proxies (e.g. Avast Web Shield):**
> If `pip` inside the Docker build reports `CERTIFICATE_VERIFY_FAILED`, export the host's public root CA as base64 in `EXTRA_CA_CERT_B64` before building so the container verifies TLS cleanly without disabling certificate checks.

Verify services:

- Backend health: `http://127.0.0.1:8000/health`
- MinIO connection & bucket check: `http://127.0.0.1:8000/minio-test`
- Testbed UI: `http://127.0.0.1:5500/index.html`
- MinIO Console: `http://127.0.0.1:9001`

## Running M1.4 Tests

Offline unit & artifact checks:

```bash
python -m unittest tests/test_m1_4_deployment.py
```

Live end-to-end check against the running Docker Compose stack:

```bash
# PowerShell
$env:RUN_M1_4_LIVE="1"; python -m unittest tests/test_m1_4_deployment.py
```

## Stop & Cleanup

```bash
docker compose down
```
