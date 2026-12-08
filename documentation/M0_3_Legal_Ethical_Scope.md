
# M0.3 – Legal and Ethical Scope

## 1. Introduction

Security testing is an important part of developing secure web applications. However, all security testing activities must be performed legally and ethically.

Our project, "Securing Direct-to-Cloud File Uploads in Modern Web Applications Using Autonomous AI Agents", focuses on identifying security weaknesses in direct-to-cloud file upload workflows.

## 2. Project Testing Scope

The project focuses on testing the security of direct-to-cloud file upload mechanisms.

The testing activities include:

- Observing upload requests.
- Examining temporary upload credentials.
- Checking credential validity information.
- Reviewing file type and file size restrictions.
- Examining file overwrite protection.
- Reviewing object access permissions.
- Checking callback notification validation.

## 3. Authorization Policy

Security testing will only be performed on:

- Our own locally hosted test applications.
- Our own MinIO storage environment.
- Cloud resources owned by the team or explicitly authorized for testing.

Testing against third-party websites or cloud storage accounts without permission is strictly prohibited.

## 4. Ethical Testing Guidelines

The team will follow these guidelines:

1. Obtain authorization before testing any target.
2. Use only test files and non-sensitive data.
3. Avoid accessing other users' files.
4. Do not damage, modify or delete unrelated data.
5. Avoid excessive requests that may affect service availability.
6. Store security evidence safely.
7. Report identified issues responsibly.

## 5. Safe Testing Environment

Our project uses the following technologies:

- FastAPI for backend services.
- MinIO for local object storage.
- Docker for running the storage environment.
- Browser extension for observing upload activity.
- Python security testing modules.

The initial testing environment is locally hosted and controlled by the project team.

## 6. Legal Considerations

The team will follow applicable Indian laws, including the Information Technology Act, 2000, and relevant amendments.

The team will also respect cloud provider terms of service and testing policies.

No unauthorized access, data theft or disruption will be performed.

## 7. Responsible Disclosure

If a security weakness is identified:

1. Record the observation and supporting evidence.
2. Verify the issue in the authorized test environment.
3. Document its possible impact.
4. Prepare suitable remediation recommendations.
5. Report the issue to the authorized owner through an appropriate channel.

## 8. Project Limitations

- Testing is limited to authorized environments.
- The project does not perform attacks against public websites.
- Findings must be supported by collected evidence.
- Preliminary metadata observations will not be treated as confirmed vulnerabilities.

## 9. Conclusion

Our project follows a controlled and ethical security testing approach. Authorization, privacy, responsible disclosure and safe testing practices are essential throughout the development and evaluation process.
