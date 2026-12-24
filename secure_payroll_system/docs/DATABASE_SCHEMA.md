# Database Schema

SQLite 3 database `data/payroll.db`, created by `database.py` (`Database.initialise`). The authoritative definition is the `SCHEMA` string in `database.py`; this document explains it.

General rules:

- `PRAGMA foreign_keys = ON` on every connection, write-ahead logging (`journal_mode = WAL`).
- Every write runs inside `BEGIN IMMEDIATE ... COMMIT`; any exception rolls the whole operation back.
- Every statement is parameterised.
- Columns ending in `_enc` hold AES-256-GCM tokens of the form `gcm1:<base64(nonce || ciphertext || tag)>`. They never hold plaintext.
- Timestamps are ISO-8601 UTC text, except OTP and lockout times, which are epoch seconds (REAL) so they can be compared numerically.

## Relationships

```
employees 1---1 users                 (users.employee_id, UNIQUE)
employees 1---* attendance            (attendance.employee_id)
employees 1---1 salary_structures     (current approved gross salary)
employees 1---* salary_changes        (history of proposals and decisions)
payroll_batches 1---* salary_records  (salary_records.batch_id)
employees 1---* salary_records        (salary_records.employee_id)
payroll_batches 1---0..1 scheduler_runs
```

## Tables

### employees

| Column | Type | Constraints | Notes |
|---|---|---|---|
| employee_id | INTEGER | PRIMARY KEY AUTOINCREMENT | unique employee ID |
| employee_code | TEXT | NOT NULL, UNIQUE | display ID, `EMP-0001` |
| full_name, department, designation | TEXT | NOT NULL | |
| email | TEXT | | |
| join_date | TEXT | NOT NULL | `YYYY-MM-DD` |
| status | TEXT | CHECK IN ('ACTIVE','INACTIVE') | only active employees are paid |
| cnic_enc | TEXT | NOT NULL | AES-256-GCM, AAD `employees.cnic:<id>` |
| bank_account_enc | TEXT | NOT NULL | AES-256-GCM, AAD `employees.bank_account:<id>` |
| created_at, updated_at | TEXT | NOT NULL | |

### users

| Column | Type | Constraints | Notes |
|---|---|---|---|
| user_id | INTEGER | PRIMARY KEY AUTOINCREMENT | |
| username | TEXT | NOT NULL, UNIQUE, COLLATE NOCASE | |
| password_hash | TEXT | NOT NULL | bcrypt (`$2b$12$...`), salt embedded |
| role | TEXT | CHECK IN ('EMPLOYEE','HR','FINANCE') | FINANCE is the proposal's Admin/Finance |
| employee_id | INTEGER | UNIQUE, FK employees | links the login to an employee record |
| is_active | INTEGER | CHECK IN (0,1) | deactivated accounts cannot log in |
| must_change_password | INTEGER | CHECK IN (0,1) | set for temporary passwords |
| created_at, password_changed_at | TEXT | | |

### attendance

| Column | Type | Constraints |
|---|---|---|
| attendance_id | INTEGER | PRIMARY KEY AUTOINCREMENT |
| employee_id | INTEGER | NOT NULL, FK employees |
| work_date | TEXT | NOT NULL (`YYYY-MM-DD`) |
| status | TEXT | CHECK IN ('PRESENT','ABSENT','LEAVE') |
| recorded_by, recorded_at | TEXT | NOT NULL |
| | | UNIQUE (employee_id, work_date) |

### salary_structures

Current approved gross salary, one row per employee.

| Column | Type | Constraints | Notes |
|---|---|---|---|
| employee_id | INTEGER | PRIMARY KEY, FK employees | |
| gross_salary_enc | TEXT | NOT NULL | AAD `salary_structures.gross_salary:<employee_id>` |
| effective_from | TEXT | NOT NULL | |
| approved_change_id | INTEGER | FK salary_changes | the decision that set this value |
| updated_at | TEXT | NOT NULL | |

### salary_changes

Every salary proposal by HR and the Finance decision on it.

| Column | Type | Constraints |
|---|---|---|
| change_id | INTEGER | PRIMARY KEY AUTOINCREMENT |
| employee_id | INTEGER | NOT NULL, FK employees |
| old_gross_enc | TEXT | AES-256-GCM or NULL |
| new_gross_enc | TEXT | NOT NULL, AES-256-GCM |
| reason | TEXT | NOT NULL |
| status | TEXT | CHECK IN ('PENDING','APPROVED','REJECTED') |
| requested_by, requested_at | TEXT | NOT NULL |
| decided_by, decided_at, decision_note | TEXT | |

Unique index `ux_salary_change_pending` on `(employee_id) WHERE status = 'PENDING'`: at most one open request per employee.

### payroll_batches

| Column | Type | Constraints | Notes |
|---|---|---|---|
| batch_id | INTEGER | PRIMARY KEY AUTOINCREMENT | |
| payroll_month | TEXT | NOT NULL, CHECK GLOB `YYYY-MM` | |
| status | TEXT | CHECK IN ('PENDING_FINANCE_APPROVAL','APPROVED','REJECTED') | default pending |
| prepared_by | TEXT | NOT NULL | HR username or `SYSTEM` |
| prepared_via | TEXT | CHECK IN ('MANUAL','SCHEDULER','LAB_TRIGGER') | |
| prepared_at | TEXT | NOT NULL | |
| employee_count | INTEGER | NOT NULL | used to detect deleted records |
| total_net_enc | TEXT | | AAD `payroll_batches.total_net:<batch_id>` |
| notes | TEXT | | skipped employees |
| approved_by, approved_at | TEXT | | |
| rejected_by, rejected_at, rejection_reason | TEXT | | |
| batch_signature | TEXT | | RSA-PSS over the batch manifest, base64 |
| signature_algorithm | TEXT | | `RSA-PSS-SHA256` |

**Duplicate guard:** unique index `ux_payroll_month_live` on `(payroll_month) WHERE status <> 'REJECTED'`. Only one live batch can exist per month; a rejected batch stays for the record and frees the month.

### salary_records

One row per employee per batch.

| Column | Type | Constraints | Notes |
|---|---|---|---|
| record_id | INTEGER | PRIMARY KEY AUTOINCREMENT | |
| batch_id | INTEGER | NOT NULL, FK payroll_batches | |
| employee_id | INTEGER | NOT NULL, FK employees | |
| employee_code, employee_name | TEXT | NOT NULL | snapshot at payroll time |
| payroll_month | TEXT | NOT NULL | |
| working_days, days_present, days_absent, days_leave | INTEGER | CHECK >= 0 | covered by the HMAC |
| statutory_rate | TEXT | NOT NULL | lab rate used, e.g. `0.06` |
| gross_salary_enc, absence_deduction_enc, statutory_deduction_enc, net_salary_enc | TEXT | NOT NULL | AAD `salary_records.<column>:<batch_id>:<employee_id>` |
| record_hmac | TEXT | NOT NULL | HMAC-SHA256 (hex) over the canonical record |
| slip_signature | TEXT | | RSA-PSS over the slip document, set on approval |
| signed_at, created_at | TEXT | | |
| | | UNIQUE (batch_id, employee_id) | |

The HMAC covers: batch ID, employee ID, payroll month, working/present/absent/leave days, statutory rate, gross salary, absence deduction, statutory deduction and net salary.

### otp_challenges

| Column | Type | Notes |
|---|---|---|
| challenge_id | INTEGER PK | |
| username, purpose | TEXT | purpose `LOGIN` or `STEP_UP` |
| otp_salt | TEXT | random 16 bytes, hex |
| otp_hash | TEXT | HMAC-SHA256(key outside DB, salt + code). The code itself is never stored |
| issued_at, expires_at | REAL | expires 180 s after issue |
| attempts | INTEGER | wrong guesses on this challenge |
| consumed | INTEGER (0/1) | single use |
| client_ip | TEXT | |

### sessions

Login sessions for accountability: `session_id` (PK), `username`, `role`, `client_ip`, `transport` (`secure` / `plaintext`), `started_at`, `mfa_verified_at`, `ended_at`, `end_reason`.

### lockouts

| Column | Type | Notes |
|---|---|---|
| subject_type | TEXT | CHECK IN ('USER','IP') |
| subject | TEXT | username or client address |
| failed_count | INTEGER | consecutive failures |
| last_failure_at, locked_until | REAL | epoch seconds |
| | | PRIMARY KEY (subject_type, subject) |

### audit_log

| Column | Type | Notes |
|---|---|---|
| audit_id | INTEGER PK AUTOINCREMENT | |
| timestamp | TEXT | UTC |
| actor | TEXT | username, `SYSTEM`, `SEED`, `LAB_DEMO` or `anonymous` |
| role | TEXT | role at the time |
| action | TEXT | e.g. `LOGIN`, `PAYROLL_APPROVAL`, `ACCESS_DENIED` |
| record_id | TEXT | e.g. `batch:2`, `employee:5` |
| result | TEXT | CHECK IN ('SUCCESS','FAILED','DENIED') |
| client_ip | TEXT | |
| description | TEXT | never contains secrets |
| prev_hmac | TEXT | HMAC of the previous entry (`GENESIS` for the first) |
| entry_hmac | TEXT | HMAC-SHA256 over this entry and `prev_hmac` |

### scheduler_runs, scheduler_state, schema_info

- `scheduler_runs(payroll_month PRIMARY KEY, trigger_type, triggered_at, batch_id FK, outcome)`: the scheduler's own `YYYY-MM` duplicate guard, written in the same transaction as the batch.
- `scheduler_state(key PRIMARY KEY, value, updated_at)`: last check time and result.
- `schema_info(key PRIMARY KEY, value)`: schema version.

## What a database-only attacker sees

```
python lab_db_tool.py show employees --limit 1
python lab_db_tool.py show salary_records --limit 1
```

Names, departments, attendance counts and statuses are readable. CNICs, bank accounts and every salary amount are `gcm1:` tokens; passwords are bcrypt hashes; OTPs are keyed hashes. Any edit to a salary record is detected (see `python demo.py tamper`).
