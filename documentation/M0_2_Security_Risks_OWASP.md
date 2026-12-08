
# M0.2 – Six Security Risk Classes and OWASP Mapping

## 1. Introduction

Direct-to-cloud file uploads provide convenience, but improper security configurations can expose applications to different vulnerabilities.

Our project focuses on six security risk classes identified in the base research paper.

## 2. Six Security Risk Classes

### V1 – Unrestricted Upload Credential Acquisition

Upload credentials may be exposed or obtained by unauthorized users.

Security concern:
- Credentials may be accessible to unintended users.
- Exposed credentials may allow unauthorized uploads.

Security approach:
- Protect credentials.
- Restrict credential access.
- Avoid exposing secret keys in browser logs.

### V2 – Upload Credentials Validity Flaw

Upload credentials may remain valid longer than necessary or have improper validity restrictions.

Security concern:
- Stolen credentials may be reused.
- Long validity periods increase exposure.

Security approach:
- Use short-lived credentials.
- Set appropriate expiry times.
- Restrict permitted operations.

### V3 – Unrestricted File Types and File Size

Applications may accept files without properly enforcing allowed file types and size limits.

Security concern:
- Unexpected file types may be uploaded.
- Very large files may consume storage and resources.

Security approach:
- Define allowed file types.
- Enforce maximum file sizes.
- Validate files on the server side.

### V4 – File Overwriting

An upload process may allow users to overwrite existing objects without proper authorization.

Security concern:
- Existing files may be replaced.
- Important data may be lost.

Security approach:
- Use unique object names.
- Apply appropriate write permissions.
- Control overwrite operations.

### V5 – File Stealing

Unauthorized users may gain access to uploaded objects.

Security concern:
- Private files may become publicly accessible.
- Unauthorized users may download sensitive data.

Security approach:
- Apply access controls.
- Restrict public access.
- Verify object permissions.

### V6 – Callback Notification Spoofing

An attacker may attempt to send fake upload-completion notifications.

Security concern:
- Applications may accept forged notifications.
- Incorrect upload status may be recorded.

Security approach:
- Verify callback authenticity.
- Validate notification data.
- Confirm upload status with cloud storage.

## 3. OWASP Security Testing References

OWASP Web Security Testing Guide (WSTG) provides guidance for testing web application security.

OWASP Application Security Verification Standard (ASVS) provides security requirements for application design and implementation.

These references help us organize and evaluate security testing.

## 4. Project Testing Approach

Our project uses the following process:

1. Observe the direct-to-cloud upload workflow.
2. Identify relevant security configurations.
3. Plan suitable security checks.
4. Collect evidence from authorized tests.
5. Verify observations.
6. Generate a security report.

## 5. Conclusion

The six risk classes provide the foundation for our security auditing framework. OWASP WSTG and ASVS provide supporting security testing guidance.
