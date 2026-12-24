# Wireshark Demonstration Guide

**Rule:** capture only your own loopback traffic, using the synthetic demo account.

Wireshark is not included with this project (<https://www.wireshark.org/download.html>). On Windows, install **Npcap** with loopback capture support when the installer offers it.

`evidence/08_wireshark_captures/` already contains two real loopback captures, `A_plaintext.pcap` and `B_encrypted.pcap`, recorded on the build machine with the scapy library. You can open them in Wireshark straight away (File > Open, then Follow > TCP Stream), or print them with `python lab_pcap_view.py <file>`. They are not Wireshark screenshots; follow this guide to make your own captures and annotated screenshots on your laptop.

## 1. Which interface to select

| System | Interface |
|---|---|
| Windows | **Adapter for loopback traffic capture** (Npcap Loopback Adapter) |
| Linux | **lo** (Loopback) |
| macOS | **lo0** |

Client and server both run on `127.0.0.1`, so the traffic never reaches Wi-Fi or Ethernet adapters.

## 2. Capture A: plaintext laboratory mode

1. Terminal 1: `python server.py --lab-insecure`
2. Wireshark: select the loopback interface, type the capture filter `tcp port 5051`, start capturing.
3. Terminal 2: `python demo.py traffic --mode plaintext`
   (logs in as `ayesha` and requests her latest salary slip; or use `python client.py --plaintext-lab` by hand)
4. Stop the capture. Save as `evidence\08_wireshark_captures\A_plaintext.pcapng`.

### Identify the TCP connection

- Display filter: `tcp.port == 5051`
- The first three packets are the TCP handshake: `[SYN]`, `[SYN, ACK]`, `[ACK]`.
- Packets marked `[PSH, ACK]` with a non-zero `Len` carry application data.
- Right-click any of them, **Follow > TCP Stream**. Client data is shown in one colour, server data in another.

### Identify the relevant packets

| Display filter | Finds |
|---|---|
| `tcp.port == 5051 && tcp.len > 0` | all application frames |
| `tcp contains "login"` | the login request |
| `tcp contains "password"` | the packet carrying the password |
| `tcp contains "net_salary"` | the salary slip response |

### What the capture should look like

Each application frame starts with a 4-byte length and then readable JSON:

```
....{"id":1,"action":"login","params":{"username":"ayesha","password":"Employee@2026"}}
....{"id":1,"ok":true,"data":{"status":"AUTHENTICATED","username":"ayesha","role":"EMPLOYEE",...}}
....{"id":3,"action":"my_slip","params":{"month":"2026-10"}}
....{"id":3,"ok":true,"data":{"slip":{..."gross_salary":"185000.00",..."net_salary":"173900.00",...}
```

**Annotate** (screenshot with arrows or highlights): the username, the password, the salary amounts.

## 3. Capture B: encrypted mode

1. Terminal 1: stop the server and start it normally: `python server.py`
2. Wireshark: capture filter `tcp port 5050`, start capturing.
3. Terminal 2: `python demo.py traffic --mode secure`
4. Stop. Save as `evidence\08_wireshark_captures\B_encrypted.pcapng`.

### What the capture should look like

- Display filter: `tcp.port == 5050`, then **Follow > TCP Stream**.
- **First client frame (hello):** readable JSON containing only `"mode":"secure"`, a random `client_nonce` and `wrapped_key`, a long base64 string. This is the AES session secret encrypted with RSA-OAEP.
- **First server frame (hello_ack):** `server_nonce` and `session_id`.
- **Everything after that:** a 4-byte length followed by bytes with no readable structure (AES-256-GCM ciphertext and tag).
- `tcp contains "password"`, `tcp contains "ayesha"`, `tcp contains "net_salary"` and `tcp contains "173900"` all return **no packets**.

**Annotate:** the `wrapped_key` field (RSA-OAEP), one ciphertext frame, and the empty result of `tcp contains "password"`.

## 4. Compare the two captures

| | A: port 5051 (plaintext lab) | B: port 5050 (default) |
|---|---|---|
| Login request | username and password readable | ciphertext |
| Salary slip | every amount readable | ciphertext |
| Message types | visible (`login`, `my_slip`) | hidden |
| Session key | none | visible only as RSA-OAEP ciphertext |
| Modify a packet in transit | accepted by the receiver | rejected: GCM authentication fails |
| Replay a captured request | accepted | rejected: message counter mismatch |

What remains visible in B: IP addresses, ports, timing and the size of each message.

## 5. Optional: an HR or Finance session

Capture `python client.py` (encrypted) while logging in as `hina.hr`. The password and the 6-digit OTP are sent inside AES-GCM frames and cannot be found with `tcp contains`.

## 6. Security conclusions

1. Anyone who can capture traffic on an unencrypted connection obtains passwords and salaries without attacking the server at all.
2. With RSA-OAEP key transport and AES-256-GCM, the same capture contains nothing usable: confidentiality.
3. The GCM tag and per-message counter mean captured traffic cannot be altered or replayed: integrity and freshness (tested in `tests/test_07_transport.py`).
4. The client encrypts the session secret to a pinned public key, so only the real server can complete the handshake: server authentication.
5. Limitation: RSA key transport gives no forward secrecy. If the transport private key leaked later, a saved capture B could be decrypted. Production systems use TLS 1.3 with ephemeral key exchange.

## 7. Evidence to keep

| File (in `evidence/08_wireshark_captures/`) | Content |
|---|---|
| `A_plaintext.pcapng` | capture A |
| `B_encrypted.pcapng` | capture B |
| `A_plaintext_annotated.png` | Follow TCP Stream with password and salary highlighted |
| `B_encrypted_annotated.png` | Follow TCP Stream showing wrapped key and ciphertext |
| `B_filter_no_password.png` | empty result of `tcp contains "password"` |
