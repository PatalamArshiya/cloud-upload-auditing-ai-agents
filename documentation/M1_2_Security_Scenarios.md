# M1.2 – V1 to V6 SAFE and VULNERABLE Security Scenarios

Each of the six risk classes from the benchmark (`V1`–`V6`) is implemented in `security_tests/` and backed by toggleable `SAFE` (default) and `VULNERABLE` lab behaviors in `backend/main.py`.

## Module Mapping

| Risk ID | Risk Class | Module | SAFE (`KNOWN_GOOD`) Behavior | VULNERABLE (`KNOWN_BAD`) Behavior |
|---|---|---|---|---|
| **V1** | Unrestricted upload credential acquisition | `security_tests/authentication.py` | Requires valid `x-api-key` & allowed `x-user-id`; scopes credential to single object | Issues upload URL without auth/identity validation and reports `bucket:*` scope |
| **V2** | Upload credentials validity flaw | `security_tests/credential_validity.py` | Enforces TTL `<= 60s` (`<= 300s` policy); MinIO rejects expired presigned URLs | Issues long-lived credential (`86400s` > `300s` policy threshold) |
| **V3** | Unrestricted file types & size | `security_tests/file_restrictions.py` | Rejects disallowed MIME types (`415`) and oversized files (`413`) | Accepts disallowed MIME types and oversized requests |
| **V4** | File overwriting | `security_tests/overwrite.py` | Checks MinIO `stat_object` and returns `409` (or generates unique key) | Reuses key without checking existence, overwriting baseline object |
| **V5** | File stealing | `security_tests/access_control.py` | `GET /object-download` enforces owner check (`403` for other users) | Skips ownership check, allowing unauthorized identity to read fixture |
| **V6** | Callback notification spoofing | `security_tests/callback_security.py` | `POST /upload-callback` verifies HMAC signature and object existence in MinIO | Accepts forged callback without signature/existence check and marks `UPLOADED` |

## Lab Mode Control

- `GET /lab-mode` — view current `V1`–`V6` mode settings (`SAFE` by default).
- `POST /lab-mode` — switch individual risks (`{"modes": {"V1": "VULNERABLE"}}`) or apply presets (`{"preset": "SAFE" | "VULNERABLE", "reset_state": true}`). Intended strictly for isolated local lab testing.

## Running M1.2 Tests

Offline suite (using `TestClient` + in-memory object store):

```bash
python -m unittest -v tests/test_m1_2_security_scenarios.py
```

Live suite against Docker Compose + MinIO (includes real post-expiry test for V2):

```bash
# PowerShell
$env:RUN_M1_2_LIVE="1"; python -m unittest -v tests/test_m1_2_security_scenarios.py
```
