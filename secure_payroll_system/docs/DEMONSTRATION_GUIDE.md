# Live Demonstration Script

A complete walk-through of the Secure Payroll System in a logical order, about 20-25 minutes. Each step lists what to run, what to type, what should happen and which security feature it shows.

Month names below assume the demo is run in **December 2026** (so `2026-10` is the signed month and `2026-11` is free). `seed_data.py` prints the actual months for your date: use the ones it prints.

**Batch numbers on or after the 23rd:** when the server starts on or after the 23rd, the scheduler immediately prepares the current month's batch (batch #2). The batch HR prepares in step 7 is then **#3**, so use the number the client prints instead of `2` in steps 7, 9 and 14. The figures in the report were recorded on the 23rd and show this.

## Before the audience arrives (5 minutes)

```powershell
cd secure_payroll_system
.\.venv\Scripts\Activate.ps1
python seed_data.py --reset --yes     # clean laboratory
python run_tests.py -q                # optional: fresh test evidence (about 90 s)
```

Open **three** PowerShell windows in the project folder, each with the virtual environment activated:

| Window | Used for |
|---|---|
| **S** (server) | `python server.py`; one-time codes appear here |
| **C** (client) | `python client.py` |
| **T** (tools) | demos, `lab_db_tool.py`, Nmap |

Accounts: `ayesha` / `Employee@2026`, `hina.hr` / `HrOfficer@2026`, `omar.fin` / `Finance@2026`.

---

## Part 1 - The working system and login security

### Step 1. Start the server

- **Run (S):** `python server.py`
- **Expect:** banner with `Encrypted port : 127.0.0.1:5050`, `Plaintext port : closed (hardened default)`, scheduler running, signing-key fingerprint.
- **Feature:** socket server, secure defaults, loopback-only listener.

### Step 2. Employee login (password only)

- **Run (C):** `python client.py`, choose `1`, username `ayesha`, password `Employee@2026`.
- **Expect:** `Signed in as ayesha (EMPLOYEE)` and the Employee dashboard with seven options only.
- **Do:** `1` My profile. CNIC and bank account are masked (`***********01-1`).
- **Feature:** salted bcrypt verification; data minimisation.

### Step 3. Signed salary slip

- **Do:** `4` View salary slip, press Enter for the suggested month.
- **Expect:** slip with gross, attendance, absence and statutory deductions, net, `APPROVED`, then `SIGNATURE VALID`.
- **Feature:** RSA-PSS signature verified on the client with the public key.
- **Do:** `0` to log out.

### Step 4. Wrong password and lockout

- **Do (C):** log in as `bilal` with a wrong password three times.
- **Expect:** twice `Invalid username or password.`, then `Too many failed attempts. Account locked for 300 seconds.` A fourth attempt with the **correct** password `Employee@2026` is still refused.
- **Feature:** 3-attempt lockout against brute force. (Finance unlocks it in step 12.)

### Step 5. HR login with OTP

- **Do (C):** log in as `hina.hr` / `HrOfficer@2026`.
- **Expect (C):** `Password accepted. A 6-digit one-time code was sent...`
- **Expect (S):** a box `DEV OTP DELIVERY ... one-time code: NNNNNN  valid for 180 seconds`.
- **Do (C):** first type a wrong code such as `000000`: `Incorrect OTP. 2 attempt(s) remaining.` Then type the real code.
- **Expect:** HR dashboard.
- **Feature:** MFA with a time-limited OTP. (Expired OTP: `python demo.py auth`, step 4.)

## Part 2 - Role-based access control and payroll workflow

### Step 6. HR work

- **Do (C, as hina.hr):**
  - `1` List employees: no CNIC, bank or salary columns.
  - `3` View full employee record, ID `1`: decrypted CNIC, bank account and salary, and the note that the access was audited.
  - `6` Record attendance: employee `2`, a working day of last month, `ABSENT`.
  - `9` Set / update a salary: employee `2`, `130000.00`, reason `Annual increment`, `yes`.
- **Expect:** `Salary change #... submitted. The new salary takes effect only after Finance approves it.`
- **Feature:** HR permissions; separation of duties on salary changes.

### Step 7. HR prepares the payroll

- **Do:** `11` Prepare monthly payroll, month `2026-11`, `yes`.
- **Expect:** `Batch #2 prepared ... Status: PENDING_FINANCE_APPROVAL`.
- **Do:** `13` View a payroll batch, `2`: the calculation table, `Batch signature: not signed yet`, `Integrity check passed`.
- **Do:** `11` again for `2026-11`.
- **Expect:** `Payroll for 2026-11 already exists ... [DUPLICATE_PAYROLL]`.
- **Feature:** payroll formula with attendance deductions, duplicate guard, pending status.
- **Point out:** the HR menu has no approval, role or audit options. Log out (`0`).

### Step 8. The server enforces RBAC, not the menu

- **Run (T):** `python demo.py rbac`
- **Expect:** a matrix of 12 requests sent as each role with hand-built messages, `DENIED` where not allowed; an employee refused another employee's slip; HR refused approval of its own batch; every denial listed from the audit log.
- **Feature:** server-side authorisation for every request, audit of denials.

### Step 9. Finance approves with password + OTP and signs

- **Do (C):** log in as `omar.fin` / `Finance@2026` plus the OTP from window S.
- **Do:** `6` Salary change requests, `7` Approve / reject: approve the request from step 6.
- **Do:** `2` Review a payroll batch `2`, then `3` Verify batch integrity `2`.
- **Do:** `4` Approve and sign a batch: `2`, `yes`, password `Finance@2026`, then the **new** one-time code from window S.
- **Expect:** `Batch #2 (2026-11) APPROVED by omar.fin`, algorithm `RSA-PSS-SHA256`, `Slips signed 10`.
- **Feature:** only Finance approves; approval needs password + fresh OTP; RSA signature.

### Step 10. Audit log

- **Do:** `12` View audit log, `30` entries, leave filters empty. Then again with result `DENIED`.
- **Expect:** logins, OTP checks, the lockout alert from step 4, attendance, salary change, payroll generation, approval, digital signature; no passwords or codes anywhere.
- **Do:** `13` Verify audit log integrity: `Audit log hash chain is intact`.
- **Feature:** complete, tamper-evident audit trail.

### Step 11. Role management

- **Do:** `8` User accounts, then `9` Change a user's role: `tariq`, `HR`, `yes`, password, new OTP.
- **Expect:** `Role of 'tariq' changed EMPLOYEE -> HR.`
- **Feature:** role changes need step-up and are logged.

### Step 12. Unlock the locked account

- **Do:** `11` Unlock a locked account: `bilal`. Stay logged in.

## Part 3 - Data protection

### Step 13. AES: what the database really contains

- **Run (T):** `python lab_db_tool.py show employees --limit 2` and `python lab_db_tool.py show salary_records --limit 1`
- **Expect:** `cnic_enc`, `bank_account_enc`, `gross_salary_enc`, `net_salary_enc` are `gcm1:...` tokens; `password_hash` (table `users`) is `$2b$12$...`.
- **Compare:** the decrypted values HR saw in step 6.
- **Run (T):** `python demo.py aes` for the full evidence, including the RSA-wrapped AES key.
- **Feature:** AES-256-GCM encryption at rest; RSA-OAEP protection of the AES key.

### Step 14. Tampering detection (the insider attack)

- **Run (T):**
  ```powershell
  python lab_db_tool.py backup
  python lab_db_tool.py sql "UPDATE salary_records SET days_absent = days_absent + 5 WHERE employee_code = 'EMP-0001'"
  ```
- **Do (C, as omar.fin):** `3` Verify batch integrity, batch `2`.
- **Expect:** `Tampered records EMP-0001`, `Batch signature INVALID`, a red `TAMPERING DETECTED ... failed HMAC-SHA256 integrity verification`.
- **Do:** `12` View audit log with action `INTEGRITY_FAILURE`.
- **Optional:** in a second client window log in as `ayesha` and view a slip: `TAMPERING DETECTED`.
- **Run (T):** `python lab_db_tool.py restore`, then verify the batch again: passes.
- **Feature:** HMAC-SHA256 record integrity. `python demo.py tamper` shows six more variants.

### Step 15. Forged salary slip

- **Do (C):** log out, log in as `ayesha`, `5` Export a salary slip (`2026-11`).
- **Run (T):** `python client.py --verify-slip exports\slip_EMP-0001_2026-11.json` gives `SIGNATURE VALID`.
- **Do:** open the JSON file in VS Code, change `"net_salary"` to `"999999.00"`, save.
- **Run (T):** the same command gives `SIGNATURE INVALID`.
- **Feature:** an altered slip fails RSA verification.

## Part 4 - Attacks and network checks

### Step 16. SQL injection: v1 vs v2

- **Run (T):** `python sqli_demo.py`
- **Expect:** normal search: 1 row in both versions. Input `' OR '1'='1' --`: `v1_vulnerable` returns all 6 salary rows, `v2_secure` returns 0. UNION payload: v1 leaks the lab credential table, v2 returns 0. Login bypass works on v1 and is rejected on v2.
- **Feature:** string-built SQL versus parameterised queries.

### Step 17. Nmap before and after hardening

- **Do (S):** `Ctrl+C`, then `python server.py --lab-insecure`.
- **Run (T):** `nmap -sT -Pn -p 5050,5051 127.0.0.1`: both open.
- Continue with step 18 before hardening.

### Step 18. Wireshark: plaintext

- **Do:** Wireshark on the loopback adapter, capture filter `tcp port 5051`, start.
- **Run (T):** `python demo.py traffic --mode plaintext`
- **Do:** stop, **Follow > TCP Stream**.
- **Expect:** `"username":"ayesha","password":"Employee@2026"` and the salary amounts in clear text.

### Step 19. Harden, rescan, capture encrypted traffic

- **Do (S):** `Ctrl+C`, then `python server.py`.
- **Run (T):** `nmap -sT -Pn -p 5050,5051 127.0.0.1`: 5050 open, 5051 closed.
- **Do:** Wireshark capture filter `tcp port 5050`, start.
- **Run (T):** `python demo.py traffic --mode secure`
- **Expect:** a hello containing `wrapped_key`, then unreadable bytes; `tcp contains "password"` finds nothing.
- **Feature:** port hardening; RSA-OAEP + AES-256-GCM transport.
- **Without Wireshark:** `python demo.py transport` prints both byte streams side by side.

## Part 5 - Automation

### Step 20. Scheduler

- **Run (T):** `python scheduler.py status`: payroll day 23, next automatic run.
- **Run (T):** `python scheduler.py trigger`: `BATCH_CREATED` for the current month.
- **Run (T):** `python scheduler.py trigger` again: `SKIPPED_DUPLICATE`.
- **Do (C, as hina.hr):** `12` Payroll batches: the new batch, prepared by `SYSTEM` via `LAB_TRIGGER`, `PENDING_FINANCE_APPROVAL`.
- **Feature:** 23rd-of-month scheduler, duplicate guard, batch held for Finance. `python demo.py scheduler` also shows the simulated 22nd/23rd/24th, a server restart and the background thread.

### Step 21. Automated tests

- **Run (T):** `python run_tests.py -q` (about 90 seconds), or show `evidence\01_test_results\unittest_results.txt`.
- **Expect:** `213 tests run, 213 passed`.

## If something goes wrong during the demo

| Problem | Recovery |
|---|---|
| Locked out | wait 5 minutes, use another account (`usman.hr`, `zainab.fin`), or unlock as Finance |
| Everything refused for 2 minutes | per-IP limit reached (10 failures); wait, or restart from a reset |
| OTP expired | log in again; a new code is printed |
| Database left tampered | `python lab_db_tool.py restore` |
| Want a clean state | stop the server, `python seed_data.py --reset --yes`, start the server |
| No Wireshark / Nmap on the machine | `python demo.py transport` and `python demo.py ports` |

## One-command fallback

Every security feature can also be shown without typing into the client:

```powershell
python demo.py all
```

runs the eleven sandbox demonstrations in order and saves their output under `evidence/`.
