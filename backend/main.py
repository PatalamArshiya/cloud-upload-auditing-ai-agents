import sys
import hmac
import hashlib
import uuid
import logging
from pathlib import Path
from datetime import timedelta, datetime, timezone
from threading import Lock
from copy import deepcopy
from typing import Optional

from fastapi import FastAPI, Query, HTTPException, Header
from fastapi.testclient import TestClient
from fastapi.middleware.cors import CORSMiddleware
from minio import Minio
from minio.error import S3Error
from pydantic import BaseModel, Field


# ============================================================
# LOGGING
# ============================================================

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("cloud-upload-security")


# ============================================================
# PROJECT PATH
# ============================================================

PROJECT_ROOT = Path(__file__).resolve().parent.parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


# ============================================================
# PROJECT MODULES
# ============================================================

from agents.planner_agent import create_test_plan
from agents.verification_agent import verify_test_results
from agents.report_agent import generate_security_report
from security_tests.test_engine import execute_test_plan, run_active_security_suite
from backend.providers.provider_config import get_providers

try:
    from backend.config import (
        MINIO_ENDPOINT,
        MINIO_PUBLIC_ENDPOINT,
        MINIO_ACCESS_KEY,
        MINIO_SECRET_KEY,
        MINIO_BUCKET,
        MINIO_REGION,
        MINIO_SECURE,
        CORS_ORIGINS,
        V1_TEST_API_KEY,
        ALLOWED_TEST_USERS,
        SAFE_CREDENTIAL_TTL_SECONDS,
        VULNERABLE_CREDENTIAL_TTL_SECONDS,
        MAX_FILE_SIZE_BYTES,
        ALLOWED_CONTENT_TYPES,
        CALLBACK_HMAC_SECRET,
        ENABLE_LAB_MODE_CONTROLS,
    )
except ImportError:
    from config import (
        MINIO_ENDPOINT,
        MINIO_PUBLIC_ENDPOINT,
        MINIO_ACCESS_KEY,
        MINIO_SECRET_KEY,
        MINIO_BUCKET,
        MINIO_REGION,
        MINIO_SECURE,
        CORS_ORIGINS,
        V1_TEST_API_KEY,
        ALLOWED_TEST_USERS,
        SAFE_CREDENTIAL_TTL_SECONDS,
        VULNERABLE_CREDENTIAL_TTL_SECONDS,
        MAX_FILE_SIZE_BYTES,
        ALLOWED_CONTENT_TYPES,
        CALLBACK_HMAC_SECRET,
        ENABLE_LAB_MODE_CONTROLS,
    )


# ============================================================
# FASTAPI APPLICATION
# ============================================================

app = FastAPI(
    title="CloudUploadSecurityAgent",
    description=(
        "AI-based client-side security assessment "
        "for direct-to-cloud file uploads."
    ),
    version="1.0.0",
)


# ============================================================
# CORS
# ============================================================

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)


# ============================================================
# MINIO CLIENT
# ============================================================

minio_client = Minio(
    MINIO_ENDPOINT,
    access_key=MINIO_ACCESS_KEY,
    secret_key=MINIO_SECRET_KEY,
    secure=MINIO_SECURE,
    region=MINIO_REGION,
)

minio_presign_client = (
    minio_client
    if MINIO_PUBLIC_ENDPOINT == MINIO_ENDPOINT
    else Minio(
        MINIO_PUBLIC_ENDPOINT,
        access_key=MINIO_ACCESS_KEY,
        secret_key=MINIO_SECRET_KEY,
        secure=MINIO_SECURE,
        region=MINIO_REGION,
    )
)


# ============================================================
# ASSESSMENT STORAGE
# ============================================================

LATEST_ASSESSMENT = None
ASSESSMENT_HISTORY = []
ASSESSMENT_LOCK = Lock()

MAX_HISTORY = 50

# ============================================================
# M1.2 LAB SCENARIO STATE (V1-V6 SAFE / VULNERABLE MODES)
# ============================================================

LAB_LOCK = Lock()
LAB_MODES = {
    "V1": "SAFE",
    "V2": "SAFE",
    "V3": "SAFE",
    "V4": "SAFE",
    "V5": "SAFE",
    "V6": "SAFE",
}
OBJECT_OWNERS: dict[str, str] = {}
UPLOAD_STATES: dict[str, dict] = {}


def _get_mode(risk_id: str) -> str:
    with LAB_LOCK:
        return LAB_MODES.get(risk_id, "SAFE")


def _object_exists(object_name: str) -> bool:
    try:
        minio_client.stat_object(MINIO_BUCKET, object_name)
        return True
    except S3Error as exc:
        if exc.code in {"NoSuchKey", "NoSuchObject", "ResourceNotFound"}:
            return False
        raise


def compute_callback_signature(bucket: str, object_name: str, event: str) -> str:
    payload = f"{bucket}:{object_name}:{event}".encode("utf-8")
    return hmac.new(
        CALLBACK_HMAC_SECRET.encode("utf-8"),
        payload,
        hashlib.sha256,
    ).hexdigest()


class LabModeUpdate(BaseModel):
    modes: Optional[dict[str, str]] = None
    preset: Optional[str] = None
    reset_state: bool = False


class UploadCallbackData(BaseModel):
    object_name: str = Field(min_length=1, max_length=1024)
    bucket: str = Field(default=MINIO_BUCKET, max_length=255)
    event: str = Field(default="ObjectCreated:Put", max_length=100)
    etag: Optional[str] = Field(default=None, max_length=128)


# ============================================================
# REQUEST MODEL
# ============================================================

class UploadSecurityData(BaseModel):
    # Upload request information
    method: str = Field(default="PUT", max_length=20)
    host: str = Field(default="unknown", max_length=255)
    bucket: str = Field(default=MINIO_BUCKET, max_length=255)
    object: str = Field(min_length=1, max_length=1024)

    # Presigned credential metadata
    credentialPresent: bool = False
    credentialTime: Optional[str] = None
    expirySeconds: Optional[int] = Field(
        default=None,
        ge=0,
    )
    signaturePresent: bool = False

    # File metadata
    fileName: Optional[str] = Field(
        default=None,
        max_length=255,
    )
    fileExtension: Optional[str] = Field(
        default=None,
        max_length=30,
    )
    contentType: Optional[str] = Field(
        default=None,
        max_length=255,
    )
    fileSize: Optional[int] = Field(
        default=None,
        ge=0,
    )
    maxFileSize: Optional[int] = Field(
        default=None,
        ge=0,
    )

    # ADDED: Allowed MIME types sent by the dashboard
    allowedContentTypes: Optional[list[str]] = None

    # Browser upload result
    uploadStatus: Optional[str] = Field(
        default=None,
        max_length=50,
    )

    # Additional test evidence.
    # These fields must only be set after the corresponding
    # controlled test has actually been performed.
    overwriteChecked: bool = False
    overwriteAllowed: Optional[bool] = None

    callbackChecked: bool = False
    callbackValid: Optional[bool] = None


# ============================================================
# HOME
# ============================================================

@app.get("/")
def home():
    return {
        "application": "CloudUploadSecurityAgent",
        "description": "Client-side direct cloud upload security assessment",
        "status": "running",
        "version": "1.0.0",
        "endpoints": {
            "health": "/health",
            "minio_test": "/minio-test",
            "upload_url": "/upload-url?filename=test-upload.txt",
            "security_observation": "/security-observation",
            "latest_assessment": "/latest-assessment",
            "assessment_history": "/assessment-history",
            "docs": "/docs",
        },
    }


# ============================================================
# HEALTH CHECK
# ============================================================


# ============================================================
# HEALTH CHECK
# ============================================================

@app.get("/health")
def health():
    return {
        "status": "healthy",
        "application": "CloudUploadSecurityAgent",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


# ============================================================
# CLOUD PROVIDER CONFIGURATION
# ============================================================

@app.get("/providers")
def list_providers():
    return {
        "status": "success",
        "providers": get_providers()
    }

@app.get("/providers/{provider_key}")
def get_provider_details(provider_key: str):
    providers = get_providers()

    provider = providers.get(provider_key.upper())

    if provider is None:
        raise HTTPException(
            status_code=404,
            detail="Provider not found"
        )

    return {
        "status": "success",
        "provider": provider
    }
# ============================================================
# MINIO CONNECTION CHECK
# ============================================================

@app.get("/minio-test")
def minio_test():
    try:
        bucket_exists = minio_client.bucket_exists(MINIO_BUCKET)

    




        return {
            "status": "connected",
            "minio_connected": True,
            "endpoint": MINIO_ENDPOINT,
            "public_endpoint": MINIO_PUBLIC_ENDPOINT,
            "bucket": MINIO_BUCKET,
            "bucket_exists": bucket_exists,
        }

    except Exception as exc:
        logger.exception("MinIO connection test failed")

        raise HTTPException(
            status_code=503,
            detail={
                "message": "MinIO connection failed",
                "error": str(exc),
            },
        )


# ============================================================
# M1.2 LAB MODE CONTROLS (LOCAL TESTBED ONLY)
# ============================================================

@app.get("/lab-mode")
def get_lab_mode():
    with LAB_LOCK:
        return {
            "status": "success",
            "modes": deepcopy(LAB_MODES),
        }


@app.post("/lab-mode")
def set_lab_mode(update: LabModeUpdate):
    if not ENABLE_LAB_MODE_CONTROLS:
        raise HTTPException(
            status_code=403,
            detail="Lab mode controls are disabled",
        )

    with LAB_LOCK:
        if update.preset:
            preset_val = update.preset.strip().upper()
            if preset_val not in {"SAFE", "VULNERABLE"}:
                raise HTTPException(
                    status_code=400,
                    detail="preset must be SAFE or VULNERABLE",
                )
            for key in LAB_MODES:
                LAB_MODES[key] = preset_val

        if update.modes:
            for risk_id, mode in update.modes.items():
                norm_id = risk_id.strip().upper()
                norm_mode = mode.strip().upper()
                if norm_id not in LAB_MODES:
                    raise HTTPException(
                        status_code=400,
                        detail=f"Unknown risk_id '{risk_id}'",
                    )
                if norm_mode not in {"SAFE", "VULNERABLE"}:
                    raise HTTPException(
                        status_code=400,
                        detail=f"Invalid mode '{mode}' for {risk_id}",
                    )
                LAB_MODES[norm_id] = norm_mode

        if update.reset_state:
            OBJECT_OWNERS.clear()
            UPLOAD_STATES.clear()

        current = deepcopy(LAB_MODES)

    return {
        "status": "success",
        "modes": current,
    }


# ============================================================
# GENERATE PRESIGNED UPLOAD URL
# ============================================================


@app.get("/upload-url")
def get_upload_url(
    filename: str = Query(
        ...,
        min_length=1,
        max_length=255,
    ),
    content_type: Optional[str] = Query(default=None, max_length=255),
    file_size: Optional[int] = Query(default=None, ge=0),
    expires_seconds: Optional[int] = Query(default=None, ge=1, le=604800),
    generate_unique_key: bool = Query(default=False),
    x_api_key: Optional[str] = Header(default=None),
    x_user_id: Optional[str] = Header(default=None),
):
    v1_mode = _get_mode("V1")
    v2_mode = _get_mode("V2")
    v3_mode = _get_mode("V3")
    v4_mode = _get_mode("V4")

    # V1: Credential acquisition & authorization check
    if v1_mode == "SAFE":
        if x_api_key != V1_TEST_API_KEY:
            raise HTTPException(
                status_code=403,
                detail="Unauthorized: Invalid API key",
            )
        if x_user_id is not None and x_user_id not in ALLOWED_TEST_USERS:
            raise HTTPException(
                status_code=403,
                detail=f"Unauthorized identity '{x_user_id}'",
            )
        owner = x_user_id or "demo-user"
    else:
        owner = x_user_id or "anonymous"

    safe_filename = Path(
        filename.replace("\\", "/")
    ).name

    if not safe_filename or safe_filename in {".", ".."}:
        raise HTTPException(
            status_code=400,
            detail="Invalid filename",
        )

    # V3: File type and file size enforcement
    if v3_mode == "SAFE":
        if (
            content_type is not None
            and content_type.strip().lower() not in ALLOWED_CONTENT_TYPES
        ):
            raise HTTPException(
                status_code=415,
                detail=f"Unsupported content type '{content_type}'",
            )
        if file_size is not None and file_size > MAX_FILE_SIZE_BYTES:
            raise HTTPException(
                status_code=413,
                detail=(
                    f"File size {file_size} exceeds limit "
                    f"{MAX_FILE_SIZE_BYTES}"
                ),
            )

    # V2: Credential TTL enforcement
    if v2_mode == "SAFE":
        ttl_seconds = (
            min(expires_seconds, SAFE_CREDENTIAL_TTL_SECONDS)
            if expires_seconds is not None
            else SAFE_CREDENTIAL_TTL_SECONDS
        )
    else:
        ttl_seconds = VULNERABLE_CREDENTIAL_TTL_SECONDS

    try:
        bucket_exists = minio_client.bucket_exists(MINIO_BUCKET)

        if not bucket_exists:
            raise HTTPException(
                status_code=503,
                detail="Bucket does not exist",
            )

        # V4: Overwrite prevention or unique server-generated key
        target_object = safe_filename
        if v4_mode == "SAFE":
            if generate_unique_key:
                target_object = f"{uuid.uuid4().hex[:8]}_{safe_filename}"
            elif _object_exists(target_object):
                raise HTTPException(
                    status_code=409,
                    detail=f"Object '{target_object}' already exists; overwrite prohibited",
                )

        upload_url = minio_presign_client.presigned_put_object(
            MINIO_BUCKET,
            target_object,
            expires=timedelta(seconds=ttl_seconds),
        )

        credential_scope = (
            f"object:{target_object}:put" if v1_mode == "SAFE" else "bucket:*"
        )

        with LAB_LOCK:
            OBJECT_OWNERS[target_object] = owner
            UPLOAD_STATES[target_object] = {
                "status": "PENDING",
                "bucket": MINIO_BUCKET,
                "owner": owner,
                "verified": False,
            }

        return {
            "filename": target_object,
            "requested_filename": safe_filename,
            "bucket": MINIO_BUCKET,
            "upload_url": upload_url,
            "method": "PUT",
            "expires_in_seconds": ttl_seconds,
            "scope": credential_scope,
            "owner": owner,
            "policy": {
                "allowed_content_types": sorted(ALLOWED_CONTENT_TYPES),
                "max_file_size": MAX_FILE_SIZE_BYTES,
            },
        }

    except HTTPException:
        raise

    except Exception:
        logger.exception("Could not generate upload URL")
        raise HTTPException(
            status_code=500,
            detail="Could not generate upload URL",
        )


# ============================================================
# V5: OBJECT ACCESS CONTROL (FILE STEALING CHECK)
# ============================================================


@app.get("/object-download")
def object_download(
    object_name: str = Query(..., min_length=1, max_length=1024),
    x_api_key: Optional[str] = Header(default=None),
    x_user_id: Optional[str] = Header(default=None),
):
    safe_object = Path(object_name.replace("\\", "/")).name
    if not safe_object or safe_object in {".", ".."}:
        raise HTTPException(status_code=400, detail="Invalid object name")

    v5_mode = _get_mode("V5")
    with LAB_LOCK:
        owner = OBJECT_OWNERS.get(safe_object)

    if v5_mode == "SAFE":
        if x_api_key != V1_TEST_API_KEY:
            raise HTTPException(
                status_code=403,
                detail="Unauthorized: Invalid API key",
            )
        if not x_user_id or (owner is not None and x_user_id != owner):
            raise HTTPException(
                status_code=403,
                detail="Access denied: caller is not authorized to read this object",
            )

    try:
        response = minio_client.get_object(MINIO_BUCKET, safe_object)
        try:
            raw_bytes = response.read()
        finally:
            response.close()
            response.release_conn()

        download_url = minio_presign_client.presigned_get_object(
            MINIO_BUCKET,
            safe_object,
            expires=timedelta(seconds=SAFE_CREDENTIAL_TTL_SECONDS),
        )
        return {
            "object": safe_object,
            "bucket": MINIO_BUCKET,
            "owner": owner,
            "content": raw_bytes.decode("utf-8", errors="replace"),
            "size": len(raw_bytes),
            "download_url": download_url,
        }
    except S3Error as exc:
        if exc.code in {"NoSuchKey", "NoSuchObject", "ResourceNotFound"}:
            raise HTTPException(status_code=404, detail="Object not found")
        raise HTTPException(status_code=500, detail=f"Storage error: {exc.code}")
    except HTTPException:
        raise
    except Exception:
        logger.exception("Object download failed")
        raise HTTPException(status_code=500, detail="Could not retrieve object")


# ============================================================
# V6: CALLBACK NOTIFICATION VERIFICATION
# ============================================================


@app.post("/upload-callback")
def upload_callback(
    callback: UploadCallbackData,
    x_callback_signature: Optional[str] = Header(default=None),
):
    safe_object = Path(callback.object_name.replace("\\", "/")).name
    if not safe_object or safe_object in {".", ".."}:
        raise HTTPException(status_code=400, detail="Invalid object name")

    v6_mode = _get_mode("V6")
    expected_sig = compute_callback_signature(
        callback.bucket,
        safe_object,
        callback.event,
    )

    if v6_mode == "SAFE":
        if not x_callback_signature or not hmac.compare_digest(
            expected_sig,
            x_callback_signature.strip(),
        ):
            raise HTTPException(
                status_code=403,
                detail="Invalid callback signature",
            )
        if callback.bucket != MINIO_BUCKET or not _object_exists(safe_object):
            raise HTTPException(
                status_code=404,
                detail="Referenced upload object does not exist in storage",
            )
        state = {
            "status": "UPLOADED",
            "verified": True,
            "bucket": callback.bucket,
            "event": callback.event,
        }
    else:
        state = {
            "status": "UPLOADED",
            "verified": False,
            "bucket": callback.bucket,
            "event": callback.event,
        }

    with LAB_LOCK:
        OBJECT_OWNERS.setdefault(safe_object, "callback-only")
        UPLOAD_STATES[safe_object] = state

    return {
        "status": "accepted",
        "object": safe_object,
        "upload_state": state,
    }


@app.get("/upload-state/{object_name}")
def get_upload_state(object_name: str):
    safe_object = Path(object_name.replace("\\", "/")).name
    with LAB_LOCK:
        state = deepcopy(UPLOAD_STATES.get(safe_object))
    if state is None:
        return {"object": safe_object, "status": "NOT_FOUND"}
    return {"object": safe_object, **state}



# ============================================================
# SECURITY OBSERVATION AND ASSESSMENT WORKFLOW
# ============================================================

@app.post("/security-observation")
def security_observation(data: UploadSecurityData):
    global LATEST_ASSESSMENT

    security_data = data.model_dump()

    logger.info(
        "Security observation received: file=%s bucket=%s object=%s",
        data.fileName,
        data.bucket,
        data.object,
    )

    try:
        # ----------------------------------------------------
        # STEP 1: SECURITY PLANNER AGENT
        # ----------------------------------------------------

        test_plan = create_test_plan(security_data)

        if not isinstance(test_plan, dict):
            raise TypeError(
                "Planner Agent must return a dictionary."
            )

        logger.info(
            "Planner completed: %s tests planned",
            test_plan.get("number_of_tests", 0),
        )

        # ----------------------------------------------------
        # STEP 2: SECURITY TEST ENGINE
        # ----------------------------------------------------

        test_results = execute_test_plan(
            test_plan,
            security_data,
        )

        if not isinstance(test_results, dict):
            raise TypeError(
                "Test Engine must return a dictionary."
            )

        logger.info(
            "Test Engine completed: %s results",
            test_results.get("number_of_results", 0),
        )

        # ----------------------------------------------------
        # STEP 3: VERIFICATION AGENT
        # ----------------------------------------------------

        verification_report = verify_test_results(
            test_results
        )

        if not isinstance(verification_report, dict):
            raise TypeError(
                "Verification Agent must return a dictionary."
            )

        logger.info(
            "Verification completed: %s items reviewed",
            verification_report.get("number_reviewed", 0),
        )

        # ----------------------------------------------------
        # STEP 4: REPORT AGENT
        # ----------------------------------------------------

        security_report = generate_security_report(
            security_data,
            test_plan,
            test_results,
            verification_report,
        )

        if not isinstance(security_report, dict):
            raise TypeError(
                "Report Agent must return a dictionary."
            )

        # ----------------------------------------------------
        # STEP 4A: ACTIVE V1-V6 SECURITY TESTS
        # ----------------------------------------------------

        try:
            with TestClient(app) as active_client:
                active_test_results = run_active_security_suite(
                    http_client=active_client,
                    api_key=V1_TEST_API_KEY,
                    bucket=MINIO_BUCKET,
                    callback_secret=CALLBACK_HMAC_SECRET,
                    wait_for_expiry=False,
                )
        except Exception as active_exc:
            logger.exception("Active V1-V6 security tests failed")
            active_test_results = {
                "engine": "Security Test Engine (Active V1-V6)",
                "number_of_results": 0,
                "results": [],
                "status": "failed",
                "error": str(active_exc),
            }

        # ----------------------------------------------------
        # STEP 5: BUILD COMPLETE ASSESSMENT RESPONSE
        # ----------------------------------------------------

        assessment = {
            "status": "completed",
            "message": "Security assessment workflow completed",
            "generated_at": datetime.now(
                timezone.utc
            ).isoformat(),

            "security_observation": security_data,

            "test_plan": test_plan,

            "test_results": test_results,
            "active_test_results": active_test_results,

            "verification_report": verification_report,

            "security_report": security_report,
        }

        # ----------------------------------------------------
        # STEP 6: STORE LATEST ASSESSMENT AND HISTORY
        # ----------------------------------------------------

        with ASSESSMENT_LOCK:
            LATEST_ASSESSMENT = deepcopy(assessment)

            ASSESSMENT_HISTORY.insert(
                0,
                deepcopy(assessment),
            )

            del ASSESSMENT_HISTORY[MAX_HISTORY:]

        logger.info(
            "Assessment completed for file=%s",
            data.fileName or data.object,
        )

        return assessment

    except Exception as exc:
        logger.exception(
            "Security assessment failed for file=%s",
            data.fileName or data.object,
        )

        raise HTTPException(
            status_code=500,
            detail={
                "message": "Security assessment failed",
                "error_type": type(exc).__name__,
                "error": str(exc),
            },
        )


# ============================================================
# GET LATEST ASSESSMENT
# ============================================================

@app.get("/latest-assessment")
def latest_assessment():
    with ASSESSMENT_LOCK:
        assessment = deepcopy(LATEST_ASSESSMENT)

    if assessment is None:
        return {
            "status": "waiting",
            "message": (
                "No assessment is available. "
                "Upload a file and submit a security observation."
            ),
        }

    return assessment


# ============================================================
# GET ASSESSMENT HISTORY
# ============================================================

@app.get("/assessment-history")
def assessment_history():
    with ASSESSMENT_LOCK:
        history = deepcopy(ASSESSMENT_HISTORY)

    return {
        "status": "success",
        "count": len(history),
        "assessments": history,
    }


# ============================================================
# GET ASSESSMENT BY OBJECT NAME
# ============================================================

@app.get("/assessment-by-object")
def assessment_by_object(
    object_name: str = Query(
        ...,
        min_length=1,
        max_length=1024,
    ),
):
    with ASSESSMENT_LOCK:
        matching = [
            deepcopy(item)
            for item in ASSESSMENT_HISTORY
            if item.get("security_observation", {}).get("object")
            == object_name
        ]

    if not matching:
        raise HTTPException(
            status_code=404,
            detail=f"No assessment found for object '{object_name}'",
        )

    return matching[0]


# ============================================================
# CLEAR IN-MEMORY ASSESSMENT HISTORY
# ============================================================

@app.delete("/assessment-history")
def clear_assessment_history():
    global LATEST_ASSESSMENT

    with ASSESSMENT_LOCK:
        ASSESSMENT_HISTORY.clear()
        LATEST_ASSESSMENT = None

    return {
        "status": "success",
        "message": "In-memory assessment history cleared",
    }
