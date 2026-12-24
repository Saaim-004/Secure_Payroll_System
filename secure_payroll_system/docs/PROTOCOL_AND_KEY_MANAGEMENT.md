# Protocol, Authentication Workflow and Key Management

## 1. Wire protocol

### Framing

Every message is one frame:

```
+----------------------+---------------------------+
| length (4 bytes, BE) | payload (length bytes)    |
+----------------------+---------------------------+
```

The server rejects a length of 0 or more than 1 MiB before allocating anything, so a client cannot exhaust memory. The handshake frames are limited to 8 KiB.

### Application messages (JSON)

```
request : {"id": 7, "action": "my_slip", "params": {"month": "2026-11"}}
response: {"id": 7, "ok": true,  "data": {...}}
          {"id": 7, "ok": false, "error": {"code": "ACCESS_DENIED", "message": "..."}}
```

Error messages never contain SQL, stack traces or key material. Stable error codes include `INVALID_CREDENTIALS`, `ACCOUNT_LOCKED`, `OTP_INCORRECT`, `OTP_EXPIRED`, `NOT_AUTHENTICATED`, `MFA_REQUIRED`, `STEP_UP_REQUIRED`, `ACCESS_DENIED`, `UNKNOWN_ACTION`, `VALIDATION_ERROR`, `NOT_FOUND`, `INVALID_STATE`, `DUPLICATE_PAYROLL`, `INTEGRITY_VIOLATION`, `PASSWORD_CHANGE_REQUIRED`.

### Mode B: secure session (default, port 5050)

```
client                                                         server
  | hello {client_nonce, wrapped_key = RSA-OAEP(secret)}  ------> |   plaintext frame
  | <------ hello_ack {server_nonce, session_id}                  |   plaintext frame
  |        both: (k_c2s, k_s2c) = HKDF-SHA256(secret, salt = client_nonce || server_nonce)
  | <------ finished  AES-GCM_k_s2c{ SHA-256(hello || hello_ack) }|
  | finished  AES-GCM_k_c2s{ same transcript hash } ------------> |
  | request   AES-GCM_k_c2s{ JSON }  ---------------------------> |
  | <------- response AES-GCM_k_s2c{ JSON }                       |
```

- `secret` is 32 random bytes from the operating system's CSPRNG, new for every connection.
- The client encrypts it to the **pinned** transport public key in `keys/public/transport_public.pem`. The key is never accepted from the network.
- Only the holder of the transport private key can derive the session keys, so a correct `finished` message authenticates the server. A client pinned to a different key aborts the handshake.
- Separate keys per direction; the GCM nonce is `direction (4 bytes) || message counter (8 bytes)`, and the associated data contains the session ID and counter. A replayed, dropped, reordered or modified frame fails authentication and the server closes the connection and writes `PROTOCOL_ERROR` to the audit log.
- Each listening port accepts exactly one mode, so a client cannot downgrade a normal session to plaintext.

What an eavesdropper sees: the hello (nonce and RSA ciphertext), the hello_ack (nonce, session ID) and then only ciphertext. See `python demo.py transport`.

### Mode A: plaintext laboratory session (port 5051)

The same JSON messages without encryption. The port exists only when the server is started with `--lab-insecure`, is always bound to 127.0.0.1 and exists to show in Wireshark why Mode B is needed.

## 2. Authentication workflow

```
EMPLOYEE:      login(password) --------------------------------------> AUTHENTICATED
HR / FINANCE:  login(password) -> OTP issued -> verify_otp(code) ----> AUTHENTICATED (MFA)
FINANCE, approve payroll / change role:
               step_up_begin(password, purpose) -> OTP issued
               step_up_verify(code) -> grant {purpose, 180 s, single use}
               approve_payroll(batch_id) / change_role(...)  consumes the grant
```

- The session is the TCP connection. Its state lives in server memory (`authentication.Session`); the client holds no token that could be stolen or forged.
- On every request the server re-reads the user row: a deactivated account or changed role takes effect immediately.
- Passwords: bcrypt with a per-password salt. For an unknown username a dummy hash is verified so the response time does not reveal which usernames exist, and the error message is identical.
- OTP: 6 digits from `secrets`, valid 180 s, single use, at most 3 guesses, stored as `HMAC-SHA256(otp_key, salt || code)`. A new login invalidates the previous code.
- Lockout: failed passwords and failed OTPs increment one counter per username and one per client IP. Three consecutive failures lock the account for 300 s (`PAYROLL_LOCKOUT_SECONDS`); while locked, even the correct password is refused. For HR and Finance the counter is cleared only after the OTP succeeds, so a known password does not give unlimited OTP guesses. Ten failures from one address block it for 120 s.
- Step-up grants are bound to a purpose string (`approve_payroll:<batch_id>`, `change_role:<user>:<role>`), expire after 180 s and are consumed by one use.

Request processing order in `handlers.dispatch`: envelope validation, authentication, account re-check, MFA, RBAC, step-up, parameter validation and object-level rules, handler. Every refusal is audited.

## 3. Key management

### Key hierarchy

```
keys/private/kek_private.pem        RSA-3072   key-encryption key
     | RSA-OAEP(SHA-256) unwrap at server start
     +--> keys/wrapped/data_key.wrapped       -> AES-256 data key        (field encryption)
     +--> keys/wrapped/integrity_key.wrapped  -> integrity master key
               | HKDF-SHA256(info = purpose)
               +--> salary-record HMAC key
               +--> OTP hash key
               +--> audit chain key

keys/private/transport_private.pem  RSA-3072   decrypts session secrets (RSA-OAEP)
keys/private/signing_private.pem    RSA-3072   signs approved payroll (RSA-PSS)

keys/public/transport_public.pem    given to clients (pinned)
keys/public/signing_public.pem      given to clients (verifies salary slips)
keys/public/kek_public.pem          used only when keys are generated
```

### Rules

| Rule | How it is met |
|---|---|
| Keys are generated, never hardcoded | `KeyStore.initialise` uses `rsa.generate_private_key` and `os.urandom` at first run |
| Symmetric keys are never stored in the clear | only RSA-OAEP wrapped files exist; a test scans `keys/` for the raw key bytes |
| Integrity key is separate from the database | it lives under `keys/`, not in SQLite |
| Separation by purpose | three RSA key pairs; HMAC, OTP and audit keys are independent HKDF outputs |
| Private keys are never exposed | no request returns them; `get_signing_public_key` returns the public PEM only |
| Existing keys are never overwritten | `initialise` refuses to touch a complete or a partial key directory |
| Optional at-rest protection | set `PAYROLL_KEY_PASSPHRASE` before `seed_data.py` to store private keys as encrypted PKCS#8 |
| File permissions | private key files are set to owner-only (`0600`) where the OS supports it |

### Field encryption

`gcm1:` + base64(`nonce (12 bytes)` + `ciphertext` + `tag (16 bytes)`), AES-256-GCM, fresh random nonce per value. The associated data is `<table>.<column>:<row ids>`, for example `salary_records.net_salary:2:1`. Moving a genuine ciphertext to another row or column therefore fails authentication.

### Signatures

On approval the server signs, with RSA-PSS (SHA-256, MGF1-SHA256, 32-byte salt):

1. **each salary slip**: the canonical JSON (sorted keys, fixed separators) of the slip document containing record ID, batch ID, employee ID/code/name, month, attendance, gross, deductions, net, approval status, approver and approval time;
2. **the batch manifest**: batch ID, month, approver, time, employee count, total net and, for each record, its HMAC and the SHA-256 of its slip.

The signing key is held by the server and can be used only through `approve_payroll`, which requires the Finance role, an MFA session, a matching step-up grant and a batch that passes integrity verification. The employee client rebuilds the canonical bytes from the fields it displays and verifies the signature with the pinned public key; `python client.py --verify-slip FILE` does the same offline.

## 4. Audit actions

| Action | Results | Written when |
|---|---|---|
| `LOGIN` | SUCCESS / FAILED / DENIED | every password login attempt (DENIED = refused because locked) |
| `LOGIN_MFA` | SUCCESS | login completed with password + OTP |
| `OTP_VERIFICATION` | SUCCESS / FAILED | every OTP check (login and step-up) |
| `ACCOUNT_LOCKED`, `IP_RATE_LIMITED` | DENIED | lockout alert |
| `STEP_UP` | SUCCESS / FAILED | password re-verification before a sensitive action |
| `LOGOUT` | SUCCESS | session ended (logout, disconnect, timeout, lock) |
| `PASSWORD_CHANGE` | SUCCESS / FAILED | |
| `EMPLOYEE_CREATED`, `EMPLOYEE_MODIFIED` | SUCCESS | field names only, never values |
| `SENSITIVE_DATA_ACCESS` | SUCCESS | HR decrypted a full employee record |
| `ATTENDANCE_RECORDED` | SUCCESS | single and bulk entries |
| `SALARY_CHANGE_REQUESTED`, `SALARY_CHANGE_DECISION` | SUCCESS / DENIED | amounts are not logged |
| `PAYROLL_GENERATION` | SUCCESS / FAILED | FAILED = duplicate prevented |
| `PAYROLL_APPROVAL`, `PAYROLL_REJECTION` | SUCCESS / FAILED / DENIED | |
| `DIGITAL_SIGNATURE` | SUCCESS | RSA-PSS applied |
| `BATCH_VERIFICATION`, `SLIP_ACCESS` | SUCCESS / FAILED | |
| `ROLE_CHANGE`, `ACCOUNT_STATUS_CHANGE`, `ACCOUNT_UNLOCKED` | SUCCESS | |
| `ACCESS_DENIED` | DENIED | RBAC refusal, unauthenticated request, missing step-up, unknown action |
| `INTEGRITY_FAILURE` | FAILED | AES-GCM, HMAC, signature or audit-chain verification failed |
| `PROTOCOL_ERROR` | FAILED | malformed, tampered or replayed frame; failed handshake |
| `SCHEDULER_RUN` | SUCCESS / FAILED | automatic and lab-trigger runs |
| `AUDIT_LOG_VIEWED` | SUCCESS | |
| `SQLI_DEMO`, `SEED_DATA` | SUCCESS | laboratory and seeding events |
