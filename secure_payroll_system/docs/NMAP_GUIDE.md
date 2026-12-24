# Nmap Demonstration Guide

**Rule:** scan only `127.0.0.1` (your own machine). Never scan college or public systems.

Nmap is not included with this project. Download it from <https://nmap.org/download.html> (the Windows installer also offers Npcap). The scans below use `-sT` (TCP connect scan), which works against localhost on Windows without raw-packet support, and `-Pn` (skip host discovery).

`evidence/07_nmap_scans/` already contains two real Nmap scans (`01_before_hardening.txt`, `04_after_hardening.txt`) recorded on the build machine on Linux. Follow this guide to produce the same scans on your own laptop. The file `python_port_check_NOT_nmap.txt` there is a Python socket check produced by `python demo.py ports`, not Nmap output.

## 1. Find the server's listening port

Start the server, then in a second PowerShell window:

```powershell
netstat -ano | findstr "LISTENING" | findstr "5050 5051"
Get-NetTCPConnection -State Listen -LocalPort 5050,5051 -ErrorAction SilentlyContinue
```

Linux:

```bash
ss -ltnp | grep -E ':5050|:5051'
```

Expected: `127.0.0.1:5050` in state LISTENING (and `127.0.0.1:5051` only in lab mode). The last column of `netstat -ano` is the process ID of `python.exe`.

## 2. Scan BEFORE hardening

Terminal 1:

```powershell
python server.py --lab-insecure
```

Terminal 2:

```powershell
nmap -sT -Pn -p 5050,5051 127.0.0.1
nmap -sT -Pn -p 5050,5051 127.0.0.1 -oN evidence\07_nmap_scans\01_before_hardening.txt
```

**Expected observation:** two open TCP ports.

```
PORT     STATE SERVICE
5050/tcp open  ...
5051/tcp open  ...
```

The SERVICE column is Nmap's guess from its table of well-known port numbers (commonly `mmcc` for 5050 and `ida-agent` for 5051). It is a label for the port number, not a detected protocol.

Optional wider scans:

```powershell
nmap -sT -Pn -p 1-10000 127.0.0.1 -oN evidence\07_nmap_scans\02_before_all_ports.txt
nmap -sT -Pn -sV -p 5050,5051 127.0.0.1 -oN evidence\07_nmap_scans\03_before_service_detection.txt
```

`-sV` sends probe strings to identify the service. The payroll protocol does not answer them, so expect no reliable service or version (shown as the table guess with a `?`, `tcpwrapped`, or an unrecognised fingerprint). After a `-sV` scan, log in as Finance and open **View audit log**: the probes appear as `PROTOCOL_ERROR` entries with your address. The scan was noticed and recorded.

## 3. Harden

Stop the server (`Ctrl+C`) and start it normally:

```powershell
python server.py
```

Hardening applied by the default configuration:

| Before (`--lab-insecure`) | After (default) |
|---|---|
| Plaintext laboratory port 5051 open | 5051 closed: the listener is not created |
| Two services exposed | One service: the encrypted port 5050 |
| Passwords and salaries readable on 5051 | Only RSA-OAEP / AES-256-GCM traffic exists |

In both cases the server binds to `127.0.0.1` only, so it is unreachable from other machines.

## 4. Scan AFTER hardening

```powershell
nmap -sT -Pn -p 5050,5051 127.0.0.1 -oN evidence\07_nmap_scans\04_after_hardening.txt
```

**Expected observation:**

```
PORT     STATE  SERVICE
5050/tcp open   ...
5051/tcp closed ...
```

## 5. Check the interface binding (optional)

Find your LAN address with `ipconfig` (Windows) or `ip addr` (Linux) and scan it **from the same machine**:

```powershell
nmap -sT -Pn -p 5050,5051 192.168.1.23        # replace with your own address
```

**Expected observation:** both ports closed. The server listens on the loopback interface only, so it does not answer on the network interface.

For contrast only, on an isolated lab machine, `python server.py --host 0.0.0.0` makes 5050 answer on the LAN address and the server prints a warning.

## 6. Security conclusions

1. A port scan reveals every listening service; an attacker starts here. Before hardening the scan shows an extra, unencrypted service.
2. Closing the unneeded port removes that attack surface completely: a closed port cannot be eavesdropped or attacked.
3. Binding to loopback keeps the service off the network.
4. Nmap cannot identify the remaining service by probing, and the probes are recorded in the audit log.
5. One open port still needs protection: every session on 5050 is encrypted and every request is authenticated and authorised.

## 7. Evidence to keep

| File (in `evidence/07_nmap_scans/`) | How |
|---|---|
| `01_before_hardening.txt` | command in section 2 |
| `04_after_hardening.txt` | command in section 4 |
| Screenshot of both scans side by side | PowerShell window, `Win+Shift+S` |
| Screenshot of `netstat` output | section 1 |
