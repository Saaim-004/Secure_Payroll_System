"""lab_pcap_view.py - print the TCP payloads of a packet capture file.

    python lab_pcap_view.py evidence/08_wireshark_captures/A_plaintext.pcap
    python lab_pcap_view.py FILE --find password --find net_salary

A small, dependency-free viewer for classic .pcap files (the format Wireshark
and tcpdump save). It is a convenience for the laboratory, not a replacement
for Wireshark: open the same file in Wireshark and use "Follow > TCP Stream"
to see the identical bytes.

Each packet that carries application data is shown with its direction, its
length and its bytes as text (non-printable bytes are shown as dots), which
is what Wireshark's stream view displays.
"""
from __future__ import annotations

import argparse
import struct
import sys

LINKTYPE_ETHERNET = 1
LINKTYPE_LINUX_SLL = 113
LINKTYPE_NULL = 0


def read_packets(path: str):
    """Yield (timestamp, link_type, frame_bytes) for every packet in the file."""
    with open(path, "rb") as handle:
        header = handle.read(24)
        if len(header) < 24:
            raise ValueError("not a pcap file (too short)")
        magic = struct.unpack("<I", header[:4])[0]
        if magic in (0xA1B2C3D4, 0xA1B23C4D):
            order = "<"
        elif magic in (0xD4C3B2A1, 0x4D3CB2A1):
            order = ">"
        else:
            raise ValueError("not a classic .pcap file (pcapng is not supported; "
                             "open it in Wireshark instead)")
        link_type = struct.unpack(order + "I", header[20:24])[0]
        while True:
            record = handle.read(16)
            if len(record) < 16:
                return
            seconds, fraction, captured, _original = struct.unpack(order + "IIII", record)
            yield seconds + fraction / 1_000_000, link_type, handle.read(captured)


def tcp_segment(link_type: int, frame: bytes):
    """Return (src_port, dst_port, flags, payload) for an IPv4 TCP frame, else None."""
    if link_type == LINKTYPE_ETHERNET:
        if len(frame) < 14 or frame[12:14] != b"\x08\x00":
            return None
        packet = frame[14:]
    elif link_type == LINKTYPE_LINUX_SLL:
        packet = frame[16:]
    elif link_type == LINKTYPE_NULL:
        packet = frame[4:]
    else:
        return None
    if len(packet) < 20 or packet[0] >> 4 != 4 or packet[9] != 6:
        return None
    ip_header = (packet[0] & 0x0F) * 4
    total_length = struct.unpack(">H", packet[2:4])[0]
    tcp = packet[ip_header:total_length]
    if len(tcp) < 20:
        return None
    src_port, dst_port = struct.unpack(">HH", tcp[:4])
    data_offset = (tcp[12] >> 4) * 4
    return src_port, dst_port, tcp[13], tcp[data_offset:]


def printable(data: bytes) -> str:
    return "".join(chr(byte) if 32 <= byte < 127 else "." for byte in data)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Show TCP payloads of a .pcap capture")
    parser.add_argument("file")
    parser.add_argument("--find", action="append", default=[], metavar="TEXT",
                        help="report whether TEXT occurs in the captured payloads")
    parser.add_argument("--width", type=int, default=88, help="characters per output line")
    parser.add_argument("--max-bytes", type=int, default=440,
                        help="show at most this many bytes of each packet")
    args = parser.parse_args(argv)

    try:
        packets = list(read_packets(args.file))
    except (OSError, ValueError) as exc:
        print(f"Cannot read capture: {exc}")
        return 1
    server_port = None
    stream = b""
    shown = 0
    print(f"Capture file : {args.file}")
    print(f"Packets      : {len(packets)}")
    for _timestamp, link_type, frame in packets:
        segment = tcp_segment(link_type, frame)
        if segment is None:
            continue
        src_port, dst_port, flags, payload = segment
        if server_port is None and flags & 0x02 and not flags & 0x10:   # first SYN
            server_port = dst_port
            print(f"Connection   : client port {src_port} -> server port {dst_port}")
        if not payload:
            continue
        shown += 1
        stream += payload
        direction = "client -> server" if dst_port == server_port else "server -> client"
        print(f"\n[{shown}] {direction}   {len(payload)} bytes")
        text = printable(payload[:args.max_bytes])
        for start in range(0, len(text), args.width):
            print("    " + text[start:start + args.width])
        if len(payload) > args.max_bytes:
            print(f"    ... ({len(payload) - args.max_bytes} more bytes)")
    print(f"\nData packets : {shown}   payload bytes: {len(stream)}")
    for needle in args.find:
        found = needle.encode("utf-8") in stream
        print(f"Search {needle!r:<22}: {'FOUND in the capture' if found else 'not present'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
