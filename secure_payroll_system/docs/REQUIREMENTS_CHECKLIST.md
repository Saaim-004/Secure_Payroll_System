# Requirements Checklist and Design Decisions

The proposal (*Secure Payroll System, Information Security - Project Proposal*, 4 pages) is the specification. This document lists every requirement taken from it, where it is implemented, which test proves it and which demonstration shows it.

Test references use the form `file::Class`; all files are in `tests/`.

## 1. Proposal objectives (section 4)

| # | Requirement | Implementation | Tests | Demonstration |
|---|---|---|---|---|
| O1 | Server, client and database modules | `server.py`, `client.py`, `database.py`, `security.py` + supporting modules | `test_10_end_to_end` | Guide steps 1-3 |
| O2 | Employee records | `handlers.py` (`add_employee`, `update_employee`, `get_employee`) | `test_05::EmployeeManagementTests` | `demo.py workflow` |
| O3 | Salary setup | `propose_salary_change`, `decide_salary_change`, tables `salary_changes`, `salary_structures` | `test_05::EmployeeManagementTests` | Guide steps 6, 9 |
| O4 | Monthly payroll run | `payroll.PayrollService.prepare_batch` | `test_05::PayrollBatchTests` | Guide step 7 |
| O5 | Salary slip | `payroll.slip_for_employee`, client slip view | `test_04::ObjectLevelTests` | Guide step 3 |
| O6 | Approval step | `payroll.approve_batch` | `test_05::PayrollBatchTests.test_finance_approval_workflow` | Guide step 9 |
| O7 | Audit log | `audit.py`, table `audit_log` | `test_08` | Guide step 10 |
| O8 | Salted password hashes | `security.hash_password` (bcrypt) | `test_01::PasswordHashingTests`, `test_02::EncryptionAtRestTests` | `demo.py auth` step 1 |
| O9 | 6-digit OTP, valid 3 minutes, for HR and Finance before payroll actions | `authentication.py`, `config.otp_ttl_seconds = 180` | `test_03::OtpTests` | `demo.py auth` steps 3-4 |
| O10 | Three roles enforced on the server for every request | `rbac.py`, `handlers.dispatch` | `test_04::MatrixTests` | `demo.py rbac` |
| O11 | Every allowed and denied action recorded | `audit.log` calls in every handler and refusal path | `test_08::AuditCoverageTests`, `test_04::MatrixTests.test_denied_requests_are_audited` | Guide step 10 |
| O12 | AES encryption of salary, bank account and CNIC | `security.encrypt_field` (AES-256-GCM), `_enc` columns | `test_01::AesGcmTests`, `test_02::EncryptionAtRestTests` | `demo.py aes` |
| O13 | A hash with every salary record to detect edits | `salary_records.record_hmac` (HMAC-SHA256) | `test_05::TamperingTests` | `demo.py tamper` |
| O14 | RSA protects the AES key | `KeyStore` (OAEP wrap at rest), `protocol.py` (OAEP session key) | `test_01::KeyStoreTests`, `test_01::RsaTests` | `demo.py aes` step 6 |
| O15 | RSA signature on approved payroll | `payroll._sign_batch` (RSA-PSS) | `test_05::SignatureTests` | `demo.py rsa` |
| O16 | SQL injection on weak v1, blocked by parameterised v2 | `sqli_demo.py` | `test_06` | `python sqli_demo.py` |
| O17 | Nmap scan, close unneeded ports | `server.py --lab-insecure` vs default; `docs/NMAP_GUIDE.md` | `test_07::HardenedDefaultTests` | Guide steps 17, 19 (manual) |
| O18 | Wireshark plain vs encrypted capture | two transport modes; `docs/WIRESHARK_GUIDE.md` | `test_07::EncryptedCommunicationTests` | Guide steps 18-19 (manual), `demo.py transport` |
| O19 | Attendance-based deduction calculation | `payroll.compute_salary` | `test_05::CalculationTests`, `AttendanceTests` | `demo.py workflow` |
| O20 | 3-attempt account lockout | `authentication._register_failure` | `test_03::LockoutTests` | `demo.py auth` steps 5-6 |
| O21 | Scheduler on the 23rd of each month | `scheduler.py` | `test_09` | `demo.py scheduler` |

## 2. Roles and permissions (section 5 table)

| Requirement | Enforced by | Tests |
|---|---|---|
| Employee: log in; view own slip and attendance; verify RSA signature | `my_*` actions, client-side `verify_slip_signature` | `test_04::ObjectLevelTests`, `test_05::SignatureTests` |
| Employee cannot view others' data, change salaries or touch payroll runs | RBAC matrix; employee ID taken from the session | `test_04::MatrixTests.test_employee_restrictions`, `ObjectLevelTests.test_employee_cannot_read_another_employees_slip` |
| HR: add employees, record attendance, set salaries, prepare payroll; OTP required | HR-only actions; MFA check in `dispatch` | `test_04::MatrixTests.test_hr_restrictions`, `test_password_alone_is_not_enough_for_mfa_roles` |
| HR cannot approve own changes or payroll, change roles, or view the audit log | RBAC; salary changes need Finance; `prepared_by` check | `test_04::SeparationOfDutiesTests`, `MatrixTests.test_hr_cannot_approve_manage_roles_or_read_audit` |
| Finance: approve payroll, sign with RSA private key, manage roles, view audit log; password and OTP required | Finance-only actions; step-up | `test_05::PayrollBatchTests`, `test_04::RoleManagementTests` |
| Approval only after password + OTP; role changes and approvals logged | `step_up=True` in `rbac.py`; audit in the same transaction | `test_04::RoleManagementTests`, `test_08::AuditCoverageTests` |

## 3. Additional enhancements (section 5)

| Requirement | Implementation | Tests |
|---|---|---|
| net pay = gross - (absence deductions + statutory deductions) | `payroll.compute_salary` | `test_05::CalculationTests` |
| Every component included in the record hash and the signed slip | `payroll.integrity_payload`, `_slip_document` | `test_05::TamperingTests`, `SignatureTests.test_modified_slip_fails_verification` |
| Failed login and OTP attempts tracked per username and client IP | table `lockouts` (`USER` and `IP` rows) | `test_03::LockoutTests`, `IpRateLimitTests` |
| After 3 failures the account is locked for a cooldown and an alert is written to the audit log | `ACCOUNT_LOCKED` entry | `test_03::LockoutTests.test_lockout_is_recorded_in_the_audit_log` |
| Background timer thread in the server prepares the batch on the 23rd | `scheduler.PayrollScheduler` started by `server.py` | `test_09::BackgroundThreadTests` |
| Duplicate guard for each YYYY-MM | `scheduler_runs` primary key + unique index on `payroll_batches` | `test_09::SchedulerTests.test_duplicate_guard_prevents_a_second_batch` |
| Batch stays PENDING_FINANCE_APPROVAL until Finance completes OTP and RSA sign-off | `prepare_in_transaction` + `approve_batch` | `test_09::SchedulerTests.test_scheduled_batch_still_needs_finance_otp_and_signature` |
| Lab-demo trigger for live evaluation | `python scheduler.py trigger`, client action `scheduler_trigger` | `test_09::SchedulerTests.test_lab_trigger_and_status_through_the_client`, `test_command_line_status_and_trigger` |

## 4. Methodology phases and evidence (section 7)

| Phase | Evidence required by the proposal | Where |
|---|---|---|
| 1. Basic system | Working server and client; normal payroll flow | `evidence/09_payroll_approval/full_payroll_workflow.txt`; Guide part 1-2 |
| 2. Login security | Correct, wrong and expired OTP; hashes in the database | `evidence/11_authentication_mfa/auth_mfa_lockout.txt` |
| 3. Access control | Same action tried by each role, denied where not allowed | `evidence/12_rbac_audit/rbac_matrix_and_audit.txt` |
| 4. Data protection | Database shows unreadable data; authorised user sees plain value | `evidence/04_aes_encryption/`, `evidence/02_database/` |
| 5. Signatures | Valid signature accepted; edited salary or slip rejected | `evidence/05_rsa_signature/`, `evidence/06_tampering_detection/` |
| 6. SQL injection | Attack succeeds on v1 and fails on v2 | `evidence/03_sql_injection/sqli_v1_vs_v2.txt` |
| 7. Network checks | Scan output before and after; two annotated captures | `evidence/07_nmap_scans/` (real Nmap scans), `evidence/08_wireshark_captures/` (real `.pcap` captures); annotation in Wireshark is manual |
| 8. Final report and demo | Code folder with README, demo, Nmap report, captures, report/presentation | this package; `reports/` |

## 5. Required tests (project brief, section 17)

| # | Area | Test class |
|---|---|---|
| 1 | Database initialisation | `test_02::DatabaseInitialisationTests` |
| 2 | Employee creation | `test_05::EmployeeManagementTests` |
| 3 | Password hashing and verification | `test_01::PasswordHashingTests` |
| 4, 5 | Correct / incorrect login | `test_03::LoginTests` |
| 6-9 | OTP generation, correct, incorrect, expired | `test_01::OtpTests`, `test_03::OtpTests` |
| 10 | Three-attempt lockout | `test_03::LockoutTests` |
| 11-13 | Employee / HR / Finance RBAC restrictions | `test_04::MatrixTests` |
| 14, 15 | Own slip allowed, other employee's slip refused | `test_04::ObjectLevelTests` |
| 16 | Attendance calculation | `test_05::AttendanceTests` |
| 17 | Payroll calculation | `test_05::CalculationTests`, `AttendanceTests.test_absences_flow_into_the_payroll_calculation` |
| 18 | Duplicate payroll prevention | `test_05::PayrollBatchTests` |
| 19 | Finance approval workflow | `test_05::PayrollBatchTests.test_finance_approval_workflow` |
| 20-22 | RSA signature generation, verification, invalid signature | `test_01::RsaTests`, `test_05::SignatureTests` |
| 23 | AES encryption and decryption | `test_01::AesGcmTests` |
| 24 | Database ciphertext verification | `test_02::EncryptionAtRestTests` |
| 25, 26 | Salary HMAC verification, tampering detection | `test_05::TamperingTests` |
| 27, 28 | SQL injection succeeds in v1, prevented in v2 | `test_06::SqlInjectionLabTests` |
| 29 | Encrypted socket communication | `test_07` |
| 30 | Audit log generation | `test_08` |
| 31 | Scheduler functionality | `test_09` |

## 6. Design decisions where the proposal left a choice

| Topic | Proposal text | Decision and reason |
|---|---|---|
| Password hash | "bcrypt or salted SHA-256" | **bcrypt.** It is deliberately slow, which is what resists offline guessing; a single SHA-256 is too fast. |
| Record "hash" | "store a hash with every salary record" | **Keyed HMAC-SHA256.** A plain hash can be recomputed by whoever edits the row; an HMAC needs a key that is not in the database. |
| AES mode | "AES" | **AES-256-GCM.** Authenticated encryption: a modified ciphertext is rejected rather than decrypted to garbage. Each ciphertext is also bound to its row. |
| v1 / v2 | Section 5 text says the *login function* has two forms; the topic table and phase 6 say the *employee search* | **Both are provided** in `sqli_demo.py`: `v1_vulnerable` / `v2_secure` (search) and `v1_vulnerable_login` / `v2_secure_login`. All vulnerable code runs only on a separate lab database and is never used for real authentication. |
| Who signs | "Finance signs with its private key" | The signing key is held by the server and can be used **only** through a Finance approval with password + fresh OTP. Giving the key file to a person would expose it to the client machine. |
| "RSA also protects the AES key" | not specified further | Two uses: RSA-OAEP **wraps the stored AES data key** (at rest), and RSA-OAEP **transports the per-connection AES session key** (in transit). |
| Number of RSA keys | not specified | **Three key pairs** (key-encryption, transport, signing). Using one key for decryption and signing is bad practice. RSA-3072. |
| When the OTP is asked | "for HR and Finance before payroll actions" | At **login** for HR and Finance (so no payroll action is possible without it) **and again** for Finance approval and role changes (step-up). |
| "HR cannot approve own changes" | implies an approval of salary changes | Salary changes are **requests**: HR proposes, Finance decides. HR cannot propose a change to its own salary; Finance cannot decide its own request or a change to its own salary. |
| Lockout scope | "per username and client IP" | 3 failures lock the **username** for 300 s. The **IP** limit is 10 failures / 120 s, higher because all lab clients share 127.0.0.1. Both are configurable in `config.py`. |
| Scheduler "on the 23rd" | not specified for missed days | Runs on the 23rd, or on the first check after it if the server was down (catch-up until month end). A batch rejected by Finance is not recreated automatically; HR prepares it again. |
| Statutory deductions | "fixed lab rates" | 5% lab income tax + 1% lab pension contribution on (gross - absence deduction). Clearly labelled as laboratory rates, not Pakistani tax rules. |
| Working days | not specified | Monday-Friday of the calendar month, no public holidays; working days without a mark count as present; paid leave is not deducted. |
| Admin / Finance | one role in the proposal | One role, stored as `FINANCE`, shown as "Finance / Admin". |

## 7. Improvements beyond the proposal

All are additions that do not contradict it:

- Tamper-evident audit log (HMAC hash chain) with a verification command.
- Step-up grants bound to a single action, single use, 3-minute lifetime.
- Ciphertexts bound to their row (AES-GCM associated data), so swapping encrypted values between rows is detected.
- Batch manifest signature in addition to per-slip signatures (detects added or removed records).
- Detection of a forged `APPROVED` status (approved batch without a valid signature).
- Replay, reorder and modification protection on the transport; pinned server key; no downgrade to plaintext.
- Temporary passwords that must be changed at first login; password strength rules.
- Offline slip verification (`client.py --verify-slip`).
- Uniform error for unknown users and locked accounts (no username enumeration).
- Reject / re-prepare cycle for payroll batches; Finance account unlock.
- `lab_db_tool.py` backup/restore for repeatable tampering demos.
- End-to-end tests that run the real processes and type into the console.

## 8. Not done, and why

| Item | Status |
|---|---|
| Wireshark screenshots | Two real loopback captures (`.pcap`) and two real Nmap scans are included, recorded on the build machine. Wireshark itself was not available there, so annotated Wireshark screenshots are still for the group to make (open the `.pcap` files in Wireshark). |
| Screenshots from the group's own laptop | Figures S01-S20 are real terminal sessions recorded on the build machine (Linux) and rendered as images. Replace them with Windows screenshots if the instructor requires that. |
| Test run on Windows | Tests were run on Linux (Python 3.12.3 and 3.13). Windows-specific code paths (socket options, console input, paths) are handled, but the group must run `python run_tests.py` on Windows. |
| GitHub repository | `.gitignore` and commands are provided; pushing is left to the group. |
