import sys
import logging
from pathlib import Path
from datetime import timedelta, datetime, timezone
from threading import Lock
from copy import deepcopy
from typing import Optional

from fastapi import FastAPI, Query, HTTPException, Header
from fastapi.middleware.cors import CORSMiddleware
from minio import Minio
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
from security_tests.test_engine import execute_test_plan
from backend.providers.provider_config import get_providers

from config import (
    MINIO_ENDPOINT,
    MINIO_ACCESS_KEY,
    MINIO_SECRET_KEY,
    MINIO_BUCKET,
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
    allow_origins=[
        "http://127.0.0.1:5500",
        "http://localhost:5500",
    ],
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
    secure=False,
)

# V1 Safe Configuration - Demo Authentication
V1_TEST_API_KEY = "V1-DEMO-SECRET-2026"


# ============================================================
# ASSESSMENT STORAGE
# ============================================================

LATEST_ASSESSMENT = None
ASSESSMENT_HISTORY = []
ASSESSMENT_LOCK = Lock()

MAX_HISTORY = 50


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
# GENERATE PRESIGNED UPLOAD URL
# ============================================================


@app.get("/upload-url")
def get_upload_url(
    filename: str = Query(
        ...,
        min_length=1,
        max_length=255,
    ),
    x_api_key: Optional[str] = Header(default=None),
):
    # V1 authentication check
    if x_api_key != V1_TEST_API_KEY:
        raise HTTPException(
            status_code=403,
            detail="Unauthorized: Invalid API key",
        )

    safe_filename = Path(
        filename.replace("\\", "/")
    ).name

    if not safe_filename or safe_filename in {".", ".."}:
        raise HTTPException(
            status_code=400,
            detail="Invalid filename",
        )

    try:
        bucket_exists = minio_client.bucket_exists(MINIO_BUCKET)

        if not bucket_exists:
            raise HTTPException(
                status_code=503,
                detail="Bucket does not exist",
            )

        upload_url = minio_client.presigned_put_object(
            MINIO_BUCKET,
            safe_filename,
            expires=timedelta(minutes=10),
        )

        return {
            "filename": safe_filename,
            "bucket": MINIO_BUCKET,
            "upload_url": upload_url,
            "method": "PUT",
            "expires_in_seconds": 600,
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