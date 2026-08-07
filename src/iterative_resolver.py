from __future__ import annotations

import json
import random
import socket
import struct
from pathlib import Path

TYPE_A = 1
TYPE_NS = 2
TYPE_CNAME = 5
CLASS_IN = 1
FLAG_RD = 0x0100  # rejected by root/TLD/auth servers

DEFAULT_TIMEOUT = 2.0
SERVER_MAP_PATH = Path(__file__).resolve().parent.parent / "fake_hierarchy" / "server_map.json"

MAX_CNAME_HOPS = 8
MAX_REFERRAL_DEPTH = 16


def resolve_server(server_ip: str) -> tuple[str, int]:
    data = json.loads(SERVER_MAP_PATH.read_text())
    host, port = data.get(server_ip, [server_ip, 53])
    return host, port


def send_dns_query(server_ip: str, packet: bytes, timeout: float = DEFAULT_TIMEOUT) -> socket.socket:
    host, port = resolve_server(server_ip)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    sock.sendto(packet, (host, port))
    return sock


def recv_dns_response(sock: socket.socket) -> bytes:
    response, _ = sock.recvfrom(4096)
    sock.close()
    return response


def encode_name(name: str) -> bytes:
    out = bytearray()
    for label in name.split("."):
        data = label.encode("ascii")
        out.append(len(data))
        out.extend(data)
    out.append(0)
    return bytes(out)


def decode_name(packet: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    while True:
        length = packet[offset]
        offset += 1
        if length == 0:
            break
        if length & 0xC0:
            raise ValueError("name compression not supported")
        labels.append(packet[offset:offset + length].decode("ascii"))
        offset += length
    return ".".join(labels), offset


def build_query(name: str, recursion_desired: bool) -> bytes:
    txid = random.randint(0, 0xFFFF)
    flags = FLAG_RD if recursion_desired else 0
    header = struct.pack(">HHHHHH", txid, flags, 1, 0, 0, 0)
    body = encode_name(name) + struct.pack(">HH", TYPE_A, CLASS_IN)
    return header + body


def read_rrs(packet: bytes, offset: int, count: int) -> tuple[list[dict], int]:
    rrs: list[dict] = []
    for _ in range(count):
        rname, offset = decode_name(packet, offset)
        rtype, rclass, _ttl, rdlen = struct.unpack(">HHIH", packet[offset:offset + 10])
        offset += 10
        rdata = packet[offset:offset + rdlen]
        offset += rdlen
        rrs.append({"name": rname, "type": rtype, "class": rclass, "rdata": rdata})
    return rrs, offset


def parse_response(packet: bytes) -> dict:
    _, _, qdcount, ancount, nscount, arcount = struct.unpack(">HHHHHH", packet[:12])
    offset = 12
    for _ in range(qdcount):
        _, offset = decode_name(packet, offset)
        offset += 4  # QTYPE + QCLASS
    answers, offset = read_rrs(packet, offset, ancount)
    authorities, offset = read_rrs(packet, offset, nscount)
    additionals, offset = read_rrs(packet, offset, arcount)
    return {"answers": answers, "authorities": authorities, "additionals": additionals}


def rdata_name(rdata: bytes) -> str:
    name, _ = decode_name(rdata, 0)
    return name


def rdata_ip(rdata: bytes) -> str:
    return ".".join(str(b) for b in rdata)


def query_server(server_ip: str, name: str, recursion_desired: bool) -> dict | None:
    # A silent server (timeout) is how the fake hierarchy signals NXDOMAIN.
    packet = build_query(name, recursion_desired)
    try:
        sock = send_dns_query(server_ip, packet)
        response = recv_dns_response(sock)
    except (socket.timeout, OSError):
        return None
    return parse_response(response)


def iterative_resolve(name: str, root_server: str) -> str | None:
    current = name
    for _ in range(MAX_CNAME_HOPS):
        # CNAMEs restart the walk from the root with the canonical name.
        server = root_server
        for _ in range(MAX_REFERRAL_DEPTH):
            response = query_server(server, current, recursion_desired=False)
            if response is None:
                return None

            a = next((rr for rr in response["answers"] if rr["type"] == TYPE_A), None)
            if a is not None:
                return rdata_ip(a["rdata"])

            cname = next((rr for rr in response["answers"] if rr["type"] == TYPE_CNAME), None)
            if cname is not None:
                current = rdata_name(cname["rdata"])
                break

            # Referral: pick the first NS in the authority section that has glue
            # in the additional section. NS records without glue are skipped.
            glue = {
                rr["name"]: rdata_ip(rr["rdata"])
                for rr in response["additionals"]
                if rr["type"] == TYPE_A
            }
            next_server = next(
                (
                    glue[rdata_name(rr["rdata"])]
                    for rr in response["authorities"]
                    if rr["type"] == TYPE_NS and rdata_name(rr["rdata"]) in glue
                ),
                None,
            )
            if next_server is None:
                return None
            server = next_server
        else:
            return None
    return None
