# Secure Payroll System

**A socket-based Python client-server payroll backend with cryptographic integrity, role-based access control and automated monthly scheduling.**

Information Security semester project.

| S. No | Registration No | Full Name |
|---|---|---|
| 1 | 569110 | Syed Abdullah Yaqoob |
| 2 | 563775 | Muhammad Faiq |
| 3 | 569670 | Syeda Sukaina Zawar Jaffery |
| 4 | 543234 | Rabeet Ur Rehman |
| 5 | 573559 | Muhammad Saaim Iqbal |

> **Laboratory software.** All employee data is synthetic. The SQL injection lab and the plaintext transport mode are intentionally insecure, isolated from normal operation, and must only be run on your own machine (loopback).

## Quick start (Windows PowerShell)

```powershell
cd secure_payroll_system
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python seed_data.py          # keys + database + demo accounts
python server.py             # terminal 1 (leave running; OTPs appear here)
python client.py             # terminal 2
```

Log in as `ayesha` / `Employee@2026` (Employee), `hina.hr` / `HrOfficer@2026` (HR) or `omar.fin` / `Finance@2026` (Finance). HR and Finance are asked for a 6-digit code that is printed in the **server** window.

---

## 1. Project introduction

Payroll systems hold some of the most sensitive data in an organisation: national identity numbers (CNIC), bank account numbers, attendance and monthly salaries. This project is a complete payroll backend, run as a TCP server (`server.py`) and a console client (`client.py`), that applies every topic of the Information Security course to one working system: Python, hashing, MFA, RBAC, AES, RSA, SQL injection, Nmap and Wireshark.

## 2. Problem statement

Insecure payroll systems face four recurring problems, each of which this project first demonstrates and then removes:

| Problem | How it is shown | Control that removes it |
|---|---|---|
| Insider tampering: a person with database access silently edits a salary | `python demo.py tamper`, or a live edit with `lab_db_tool.py` | HMAC-SHA256 on every salary record, AES-GCM authentication, RSA-PSS signatures |
| Weak separation of duties: one role changes salaries and approves payroll | `python demo.py rbac` | Three roles enforced on the server; HR prepares, only Finance approves, preparer can never approve |
| Injection attacks on string-built queries | `python sqli_demo.py` (v1) | Parameterised queries everywhere (v2 and `database.py`) |
| Eavesdropping and weak logins | Plaintext lab port + Wireshark, `python demo.py transport` | RSA-OAEP + AES-256-GCM sessions, bcrypt, OTP, 3-attempt lockout |

## 3. Project objectives

- **Working system:** server, client and database modules with employee records, salary setup, monthly payroll run, salary slip, approval step and audit log.
- **Authentication:** salted bcrypt password hashes and a 6-digit OTP, valid for 3 minutes, for HR and Finance before payroll actions.
- **Access control:** three roles (Employee, HR, Admin/Finance) enforced on the server for every request; every allowed and denied action is recorded.
- **Confidentiality and integrity:** AES encryption of salary, bank account and CNIC; a keyed hash with every salary record; RSA protection of the AES key and RSA signatures on approved payroll.
- **SQL injection:** the attack on a deliberately weak v1 query, then blocked by parameterised queries in v2.
- **Network checks:** Nmap scan before and after hardening; Wireshark capture of plaintext and encrypted traffic.
- **Enhancements:** attendance-based deductions, 3-attempt account lockout, and a scheduler that prepares payroll on the 23rd of each month.

## 4. Features

- Employee management with unique IDs (`EMP-0001`), encrypted CNIC and bank account, temporary first-login passwords.
- Salary management as a two-person process: HR proposes, Finance approves; full change history.
- Attendance (present / absent / paid leave) with absence deductions.
- Monthly payroll batches with duplicate prevention per `YYYY-MM`, status `PENDING_FINANCE_APPROVAL` until Finance approves.
- Salary slips with attendance, deductions, approval status and an RSA-PSS signature that the employee verifies locally or offline.
- Automatic payroll preparation on the 23rd, with a laboratory trigger.
- Tamper-evident audit log (HMAC hash chain) of every allowed, failed and denied action.
- Eleven repeatable security demonstrations that save their real output under `evidence/`.
- 213 automated tests.

## 5. Technologies used

| Area | Technology |
|---|---|
| Language | Python 3 (developed for 3.12; tested on 3.12 and 3.13) |
| Networking | TCP sockets (`socket`, `threading`), custom length-prefixed JSON protocol |
| Database | SQLite 3 through the standard `sqlite3` module |
| Password hashing | `bcrypt` (unique salt per password, cost 12) |
| Symmetric encryption | AES-256-GCM (`cryptography`) |
| Asymmetric cryptography | RSA-3072: OAEP-SHA256 (key wrapping and key transport), PSS-SHA256 (signatures) |
| Integrity | HMAC-SHA256, HKDF-SHA256 key derivation |
| Console interface | `rich` (falls back to plain text) |
| Testing | `unittest` |
| Security testing tools | Nmap, Wireshark (run manually, see `docs/`) |
| Version control | Git / GitHub |

## 6. Architecture

```
            console client (client.py, ui.py)            holds only PUBLIC keys
                         |
        TCP 127.0.0.1:5050   RSA-OAEP key exchange + AES-256-GCM frames
        (TCP 127.0.0.1:5051  plaintext lab port, only with --lab-insecure)
                         |
   server.py -----> handlers.py  (dispatch: authenticate -> MFA -> RBAC -> step-up -> handler)
        |                |
        |      +---------+----------+-----------------+----------------+
        |      |                    |                 |                |
   scheduler.py  authentication.py   payroll.py        audit.py         rbac.py
   (23rd timer)  (bcrypt, OTP,       (calculation,     (hash-chained    (permission
                  lockout, step-up)   HMAC, signing)    audit log)       matrix)
        |                |                 |                |
        +----------------+--------+--------+----------------+
                                  |
                  database.py (parameterised SQL, transactions)      security.py (KeyStore)
                                  |                                         |
                         data/payroll.db (SQLite)                  keys/  (RSA PEM, wrapped AES keys)
```

- **All** security-critical work (authentication, authorisation, cryptography, database access) happens in the server process. The client never opens the database and holds no secret key.
- One thread serves each client connection; one background thread runs the scheduler.
- The protocol, handshake and key hierarchy are described in `docs/PROTOCOL_AND_KEY_MANAGEMENT.md`.

## 7. Folder structure

```
secure_payroll_system/
  server.py            TCP server, listeners, client threads
  client.py            console client and PayrollClient network API
  database.py          SQLite schema, transactions, every SQL statement
  security.py          bcrypt, OTP, AES-GCM, RSA-OAEP/PSS, HMAC, KeyStore
  config.py            all settings (ports, key sizes, OTP lifetime, lab rates)
  protocol.py          framing, handshake, encrypted and plaintext channels
  handlers.py          request dispatcher and business logic per action
  authentication.py    login, OTP, lockout, step-up, password change
  rbac.py              role/permission matrix
  payroll.py           salary formula, batches, approval, signatures, integrity
  scheduler.py         23rd-of-month scheduler + status/trigger commands
  audit.py             tamper-evident audit log
  validation.py        server-side input validation
  errors.py            application error types
  app.py               wires services together
  ui.py                console presentation helpers
  seed_data.py         database initialisation + synthetic demo data
  demo.py              security demonstrations that save evidence
  sqli_demo.py         v1_vulnerable / v2_secure SQL injection lab (isolated)
  lab.py               disposable sandbox used by demo.py and the tests
  lab_db_tool.py       direct SQLite access for tampering demos
  lab_pcap_view.py     prints the TCP payloads of a .pcap capture (no Wireshark needed)
  run_tests.py         runs the test suite and saves the results
  requirements.txt  README.md  .gitignore
  data/                database files (generated)       data/lab/ = SQL injection lab DB
  keys/                cryptographic keys (generated)   private/ public/ wrapped/
  logs/                server log (generated)
  tests/               automated test cases
  docs/                guides: demonstration, Nmap, Wireshark, schema, protocol, checklist
  evidence/            demonstration evidence (genuine outputs + manual capture slots)
  reports/             final report (.docx) and presentation (.pptx)
```

## 8. Database design

Fourteen tables, described column by column in `docs/DATABASE_SCHEMA.md`:

`employees`, `users`, `attendance`, `salary_structures`, `salary_changes`, `payroll_batches`, `salary_records`, `otp_challenges`, `sessions`, `lockouts`, `audit_log`, `scheduler_runs`, `scheduler_state`, `schema_info`.

Key points: primary and foreign keys throughout (`PRAGMA foreign_keys = ON`), `CHECK` constraints on roles and statuses, a unique index that allows only one live batch per month, every write inside a `BEGIN IMMEDIATE` transaction, and only parameterised statements.

## 9. Role permissions

| Operation | Employee | HR | Admin / Finance |
|---|:-:|:-:|:-:|
| Log in | password | password + OTP | password + OTP |
| View own profile, attendance, salary slips; verify slip signature | yes | yes | yes |
| List / search employees (no CNIC, bank or salary shown) | no | yes | yes |
| View full decrypted employee record | no | yes | no |
| Add / update employees | no | yes | no |
| Record and view attendance | no | yes | no |
| Set / update salary (creates a request) | no | yes (not own) | no |
| Approve / reject salary change | no | no | yes (not own, not own request) |
| Prepare monthly payroll, trigger scheduler | no | yes | no |
| View payroll batches | no | yes | yes |
| Approve and sign payroll | no | no | yes + password + fresh OTP |
| Reject payroll, verify batch | no | no | yes |
| Manage roles | no | no | yes + password + fresh OTP |
| Activate / deactivate / unlock accounts | no | no | yes |
| View and verify the audit log | no | no | yes |

The matrix is one table in `rbac.py`. The server checks it for **every** request; an unknown action is denied by default. Additional object-level rules: an employee's ID always comes from the authenticated account (never from the request), and whoever prepared a batch can never approve it, even after a role change.

## 10. Security mechanisms

| Mechanism | Implementation |
|---|---|
| Password storage | bcrypt, unique salt, cost 12; hashes never leave the server |
| MFA | 6-digit OTP from `secrets`, 3-minute lifetime, single use, stored only as a keyed HMAC |
| Lockout | 3 consecutive failed passwords/OTPs lock the account for 300 s; 10 failures from one IP block that address for 120 s |
| Step-up | Payroll approval and role changes need the password and a fresh OTP, bound to that one action, single use |
| RBAC | Default-deny permission matrix enforced on the server, role re-read from the database on every request |
| Field encryption | AES-256-GCM, random 96-bit nonce, ciphertext bound to table/column/row through associated data |
| Key protection | AES data key and integrity key stored only RSA-OAEP wrapped under `keys/wrapped/` |
| Record integrity | HMAC-SHA256 over the canonical salary record, key separate from the database and from the AES key |
| Digital signatures | RSA-PSS-SHA256 on every approved slip and on the batch manifest |
| Transport | RSA-OAEP transport of a random session secret, HKDF, AES-256-GCM per direction with message counters (replay and reorder protection), pinned server key |
| SQL injection | Parameterised queries only; the vulnerable v1 code is isolated in `sqli_demo.py` |
| Audit | Every allowed/failed/denied action, HMAC hash chain, no secrets in entries |
| Network exposure | Loopback only by default, one port, plaintext port closed |

## 11. Installation instructions

Requirements: Windows 10/11 (or Linux/macOS), Python 3.10 or newer (3.12 recommended). No internet access is needed after the three packages are installed.

**Windows PowerShell**

```powershell
cd secure_payroll_system
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

If PowerShell refuses to run `Activate.ps1`, run this once in the same window and try again:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

**Linux / macOS**

```bash
cd secure_payroll_system
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

## 12. Dependencies

`requirements.txt`:

| Package | Purpose |
|---|---|
| `bcrypt` | password hashing |
| `cryptography` | AES-256-GCM, RSA-OAEP, RSA-PSS, HKDF |
| `rich` | console tables and panels |

Everything else (`socket`, `sqlite3`, `threading`, `hmac`, `secrets`, `unittest`) is in the Python standard library.

## 13. Database initialisation

```powershell
python seed_data.py
```

This one command generates the RSA keys, wraps the AES keys, creates the schema and loads the demo data. To create only an empty schema or only the keys:

```powershell
python database.py --init
python security.py --init-keys
```

To start again from an empty laboratory (deletes the lab database **and** keys):

```powershell
python seed_data.py --reset
```

## 14. Seed data creation

`seed_data.py` creates, using the same service classes as the server:

- 10 synthetic employees with encrypted CNICs (prefix `00000`, which does not exist) and bank accounts (made-up bank code `LABS`);
- 10 user accounts (6 Employee, 2 HR, 2 Finance);
- approved salaries, with one salary change left pending for Finance to decide;
- attendance for three months (two months ago, last month, this month to date);
- one approved and signed payroll (two months ago), so an employee can verify a signed slip immediately.

Last month is left free for the HR "prepare payroll" demonstration, and the current month is left for the scheduler.

## 15. How to start the server

```powershell
python server.py
```

| Option | Effect |
|---|---|
| *(none)* | hardened default: `127.0.0.1:5050`, encrypted sessions only, scheduler running |
| `--lab-insecure` | additionally opens the **plaintext** laboratory port `127.0.0.1:5051` |
| `--port 6000` | different encrypted port |
| `--host 0.0.0.0` | listen on all interfaces (prints a warning; lab machines only) |
| `--no-scheduler` | do not start the 23rd-of-month thread |

Stop the server with `Ctrl+C`. One-time codes for HR and Finance are printed in this window.

## 16. How to start the client

In a second terminal (activate the virtual environment again):

```powershell
python client.py
```

| Option | Effect |
|---|---|
| `--plaintext-lab` | connect to the plaintext lab port 5051 (server must run with `--lab-insecure`) |
| `--host`, `--port` | connect elsewhere |
| `--verify-slip FILE` | verify an exported salary slip offline and exit |
| `--plain` | plain text output without colours |

## 17. Demonstration account credentials

Synthetic, disposable laboratory accounts created by `seed_data.py`:

| Username | Role | Password | Employee |
|---|---|---|---|
| `ayesha` | Employee | `Employee@2026` | Ayesha Khan |
| `bilal` | Employee | `Employee@2026` | Bilal Ahmed |
| `sara` | Employee | `Employee@2026` | Sara Malik |
| `kamran` | Employee | `Employee@2026` | Kamran Sheikh |
| `nadia` | Employee | `Employee@2026` | Nadia Farooq |
| `tariq` | Employee | `Employee@2026` | Tariq Mehmood |
| `hina.hr` | HR | `HrOfficer@2026` | Hina Raza |
| `usman.hr` | HR | `HrOfficer@2026` | Usman Tariq |
| `omar.fin` | Admin / Finance | `Finance@2026` | Omar Siddiqui |
| `zainab.fin` | Admin / Finance | `Finance@2026` | Zainab Hussain |

OTP delivery (development channel): after the password of an HR or Finance user is accepted, the 6-digit code is printed in a box in the **server console**. It is not written to the database, to any log file or to the client.

## 18. How to run automated tests

```powershell
python run_tests.py
```

runs all 213 tests and saves the real output to `evidence/01_test_results/unittest_results.txt`. The standard runner works too:

```powershell
python -m unittest discover -s tests -v
python -m unittest tests.test_05_payroll -v          # one file
```

The tests start the real server on a free loopback port with a temporary database and keys; your `data/` directory is not touched. `tests/test_10_end_to_end.py` starts `seed_data.py`, `server.py` and `client.py` as separate processes and types into the console client.

| Test file | Tests | Covers |
|---|---:|---|
| `test_01_security.py` | 35 | bcrypt, OTP, AES-GCM, RSA-OAEP, RSA-PSS, HMAC, key store, session cipher |
| `test_02_database.py` | 14 | initialisation, constraints, ciphertext at rest |
| `test_03_authentication.py` | 31 | login, OTP (correct / wrong / expired), lockout, password change |
| `test_04_rbac.py` | 27 | every action as every role, own-slip rule, separation of duties, roles |
| `test_05_payroll.py` | 44 | employees, attendance, calculation, duplicates, approval, signatures, tampering |
| `test_06_sql_injection.py` | 11 | attack succeeds on v1, fails on v2, isolation of the lab |
| `test_07_transport.py` | 18 | encrypted vs plaintext bytes on the wire, tampered and replayed frames |
| `test_08_audit.py` | 9 | event coverage, fields, no secrets, hash chain |
| `test_09_scheduler.py` | 14 | 23rd rule, duplicate guard, restart, background thread |
| `test_10_end_to_end.py` | 10 | real processes, console sessions for all three roles |

Results recorded during development: **213 passed, 0 failed** on Linux with Python 3.12.3 (clean virtual environment from `requirements.txt`) and Python 3.13. The developer of this package ran the suite on Linux only. Run `python run_tests.py` on your Windows laptop and keep the generated file as your own evidence.

## 19. SQL injection demonstration

```powershell
python sqli_demo.py          # lab only
python demo.py sqli          # same, plus the real application's search, saved as evidence
```

`v1_vulnerable` builds its query by joining strings. With the input `' OR '1'='1' --` a user entitled to one row receives all six salary rows; a `UNION` payload dumps the lab credential table; `lab_omar' --` logs in without a password. `v2_secure` runs the same inputs as bound parameters and returns nothing. The vulnerable functions run only on `data/lab/sqli_lab.db` (they check for a marker table and refuse any other database) and are never imported by the server.

Expected output is saved in `evidence/03_sql_injection/sqli_v1_vs_v2.txt`.

## 20. Encryption demonstration

```powershell
python demo.py aes
python lab_db_tool.py show employees --limit 2     # raw rows of your real database
```

Shows the `gcm1:...` tokens stored in SQLite next to the values an authorised HR user sees, proves the plaintext is nowhere in the database file, shows that an Employee is refused, and that a wrong key, a ciphertext moved to another row and a modified ciphertext all fail authentication. It also shows the RSA-OAEP wrapped AES key.

## 21. RSA signature demonstration

```powershell
python demo.py rsa
```

HR prepares a batch (pending, unsigned), HR is refused approval, Finance is refused without step-up, Finance approves with password + OTP, the employee verifies the slip with the public key, and four kinds of forgery are rejected. In the live system: log in as an employee, choose **View salary slip and verify its signature**, then **Export a salary slip to a file**, edit a number in the exported JSON and run:

```powershell
python client.py --verify-slip exports\slip_EMP-0001_2026-10.json
```

## 22. Salary tampering demonstration

Sandbox version (repeatable, touches nothing):

```powershell
python demo.py tamper
```

Live version on your real database, with the server and a client running:

```powershell
python lab_db_tool.py backup
python lab_db_tool.py sql "UPDATE salary_records SET days_absent = days_absent + 5 WHERE employee_code = 'EMP-0001'"
```

Now view a salary slip as `ayesha`: the client shows **TAMPERING DETECTED**, and Finance sees an `INTEGRITY_FAILURE` entry in the audit log. Restore with:

```powershell
python lab_db_tool.py restore
```

(`restore` returns the whole database to the backup, including audit entries written after it.)

## 23. Nmap instructions

Full guide: `docs/NMAP_GUIDE.md`. Summary:

```powershell
python server.py --lab-insecure
nmap -sT -Pn -p 5050,5051 127.0.0.1          # before hardening: both open
# Ctrl+C, then:
python server.py
nmap -sT -Pn -p 5050,5051 127.0.0.1          # after hardening: 5051 closed
```

Scan only your own machine.

## 24. Wireshark instructions

Full guide: `docs/WIRESHARK_GUIDE.md`. Summary: capture on the loopback adapter, then run

```powershell
python demo.py traffic --mode plaintext      # server started with --lab-insecure
python demo.py traffic --mode secure
```

and compare the display filters `tcp.port == 5051` (password and salary readable) and `tcp.port == 5050` (ciphertext only).

Two real captures recorded on the build machine are already in `evidence/08_wireshark_captures/` (`A_plaintext.pcap`, `B_encrypted.pcap`). Open them in Wireshark, or print them without Wireshark:

```powershell
python lab_pcap_view.py evidence\08_wireshark_captures\A_plaintext.pcap --find password
python lab_pcap_view.py evidence\08_wireshark_captures\B_encrypted.pcap --find password
```

## 25. Scheduler demonstration

```powershell
python demo.py scheduler                         # full sandbox demonstration
python scheduler.py status                       # state of your real system
python scheduler.py trigger                      # prepare the current month now
python scheduler.py trigger --simulate-date 2027-01-23
```

HR users can also use **Scheduler status** and **Trigger scheduler now (lab demo)** in the client. Running the trigger twice shows the duplicate guard (`SKIPPED_DUPLICATE`). The batch stays `PENDING_FINANCE_APPROVAL` until Finance approves it with password + OTP.

## 26. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `Cannot start the server: The database has not been initialised` | Run `python seed_data.py` |
| `Cannot open the listening port` | Another server is running, or the port is in use: stop it or use `--port` |
| Client: `Connection problem ... refused` | Start `python server.py` first; check host and port |
| Client: `public key not found` | The client needs `keys/public/*.pem`; run `seed_data.py` in the same folder |
| `secure mode refused` / handshake error after `--reset` | Keys were regenerated; restart the server so client and server use the same keys |
| `Too many failed attempts. Try again in N seconds` | Lockout: wait, or log in as Finance and use **Unlock a locked account** |
| Everyone is refused for two minutes | The per-IP limit (10 failures) was reached; all lab clients share 127.0.0.1. Wait 120 s |
| OTP not accepted | Codes expire after 3 minutes and each login issues a new one; use the newest code in the server window |
| `Activate.ps1 cannot be loaded` | `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` |
| `Cannot unlock the ... private key` | `PAYROLL_KEY_PASSPHRASE` differs from the one used when keys were generated |
| `TAMPERING DETECTED` after a demo | `python lab_db_tool.py restore`, or `python seed_data.py --reset` |
| Odd characters in the console | Use Windows Terminal or the VS Code terminal, or `python client.py --plain` |

Optional environment variables: `PAYROLL_HOST`, `PAYROLL_PORT`, `PAYROLL_LAB_PORT`, `PAYROLL_HOME` (directory for `data/`, `keys/`, `logs/`), `PAYROLL_KEY_PASSPHRASE` (encrypts private key files), `PAYROLL_LOCKOUT_SECONDS`, `PAYROLL_DAY`, `PAYROLL_RSA_BITS`. In PowerShell: `$env:PAYROLL_KEY_PASSPHRASE = "choose a passphrase"` before `python seed_data.py` and before every `python server.py`.

## 27. Security limitations

This is a teaching system. It is honest about what it does not do:

1. **Key storage.** Private keys sit on the same machine as the database, unencrypted unless `PAYROLL_KEY_PASSPHRASE` is set. There is no HSM or operating-system key store. Someone with full access to the server machine (keys and database) can do anything; the integrity controls defend against access to the *database* alone.
2. **No forward secrecy.** As the proposal specifies, the session key is transported with RSA-OAEP. If the transport private key is ever stolen, recorded sessions can be decrypted. A production system would use TLS 1.3.
3. **Custom protocol, pinned key.** The handshake is not TLS and has no certificates; the client trusts the public key file it was given. Clients are authenticated by password and OTP, not by keys.
4. **OTP delivery is a development channel.** Printing the code on the server console is not a real second factor.
5. **Rollback is not detected.** Replacing a row with an older, genuine version of itself, restoring an old copy of the whole database, or deleting the newest audit entries is not detected (edits, insertions and deletions in the middle of the audit chain are).
6. **Ciphertext length.** AES-GCM hides content but not length, so the number of digits of a salary is visible.
7. **Lockout can be abused** to lock a known username out (denial of service); the per-IP limit affects every client behind one address.
8. **Laboratory payroll rules.** Fixed lab deduction rates (5% + 1%), Monday-Friday calendar without public holidays, unmarked days counted as present. These are not Pakistani tax or labour rules.
9. **Single node.** SQLite on one machine, no replication, no bank or tax-authority integration, console client only.
10. **Intentional weaknesses.** `sqli_demo.py` and the `--lab-insecure` port are insecure on purpose; keep them on loopback with synthetic data.
11. **Memory.** Python cannot reliably erase secrets from memory.

Lab ethics: SQL injection, lockout tests, Nmap scans and Wireshark captures are run only on our own machines or the loopback interface, never on college or public systems.

## Further documentation

| File | Content |
|---|---|
| `docs/DEMONSTRATION_GUIDE.md` | step-by-step live demonstration script |
| `docs/REQUIREMENTS_CHECKLIST.md` | every proposal requirement mapped to code, tests and demos; design decisions |
| `docs/DATABASE_SCHEMA.md` | tables, columns, constraints |
| `docs/PROTOCOL_AND_KEY_MANAGEMENT.md` | wire protocol, handshake, key hierarchy, audit actions |
| `docs/NMAP_GUIDE.md`, `docs/WIRESHARK_GUIDE.md` | network security testing |
| `evidence/README.md` | what evidence is genuine and what you must capture yourself |
| `reports/` | final report and presentation |

## Version control

```powershell
git init
git add .
git commit -m "Secure Payroll System"
```

`.gitignore` keeps keys, databases, logs and exports out of the repository. Never commit `keys/private/`.
