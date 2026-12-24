Server log files (generated).

  server.log   operational log written by server.py, including a mirror of audit
               entries. Passwords, one-time codes and keys are never logged.

The authoritative, tamper-evident audit trail is the audit_log table in the database.
