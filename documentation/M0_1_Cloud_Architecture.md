
# M0.1 – Direct-to-Cloud Upload Architecture

## 1. Introduction

Direct-to-Cloud File Upload is a technique in which users upload files directly from their browser to cloud storage without sending the complete file through the application server.

The application server generates a temporary upload URL and provides it to the client.

## 2. Traditional File Upload Architecture

In traditional file uploading, the file first reaches the application server. The server then transfers the file to cloud storage.

Flow:

User → Application Server → Cloud Storage

Limitations:
- More server workload.
- Higher bandwidth usage.
- Slower uploads for large files.

## 3. Direct-to-Cloud Upload Architecture

In direct-to-cloud uploading, the application server generates a temporary signed URL.

The browser uses this URL to upload the file directly to cloud storage.

Flow:

1. User selects a file.
2. Browser requests an upload URL.
3. Application server generates a signed URL.
4. Browser uploads the file directly to cloud storage.
5. Cloud storage returns the upload response.

## 4. Cloud Storage Providers

### AWS S3
Amazon Simple Storage Service provides object storage. Presigned URLs allow temporary access to upload or download objects.

### Google Cloud Storage
Google Cloud Storage provides object storage. Signed URLs allow users to perform specific operations for a limited period.

### Azure Blob Storage
Azure Blob Storage stores unstructured data. Shared Access Signatures (SAS) provide controlled access to storage resources.

### Alibaba Cloud OSS
Object Storage Service (OSS) provides object storage. Signed URLs allow temporary access to upload and download objects.

## 5. MinIO Implementation in Our Project

Our project currently uses MinIO as a local S3-compatible object storage system.

Technologies:
- FastAPI – Backend API
- MinIO – Object storage
- Docker – Container management
- Presigned PUT URL – Direct upload authorization

Upload flow:

Browser → FastAPI → Presigned URL → MinIO

We successfully generated a presigned URL and uploaded test-upload.txt to the upload-test-bucket.

## 6. Security Considerations

Direct-to-cloud uploads introduce security risks such as:

- Unrestricted upload credential acquisition.
- Credential validity flaws.
- Unrestricted file types and file sizes.
- File overwriting.
- File stealing.
- Callback notification spoofing.

These six risk classes will be studied and tested in our project.

## 7. Conclusion

Direct-to-cloud uploading reduces application server workload and improves upload efficiency. However, temporary credentials, file restrictions, access permissions and callback validation must be properly secured.
