
PROVIDERS = {
    "AWS_S3": {
        "provider": "Amazon S3",
        "upload_method": "Presigned URL",
        "status": "PLANNED"
    },

    "GCS": {
        "provider": "Google Cloud Storage",
        "upload_method": "Signed URL",
        "status": "PLANNED"
    },

    "AZURE_BLOB": {
        "provider": "Azure Blob Storage",
        "upload_method": "Shared Access Signature (SAS)",
        "status": "PLANNED"
    },

    "ALIBABA_OSS": {
        "provider": "Alibaba Object Storage Service",
        "upload_method": "Server-generated Signature",
        "status": "PLANNED"
    },

    "MINIO": {
        "provider": "MinIO",
        "upload_method": "S3-compatible Presigned URL",
        "status": "IMPLEMENTED"
    }
}


def get_providers():
    return PROVIDERS
