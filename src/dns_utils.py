from __future__ import annotations

import random
import socket
import struct

from src.net_utils import recv_dns_response, send_dns_query

TYPE_A = 1
TYPE_NS = 2
TYPE_CNAME = 5
CLASS_IN = 1
FLAG_RD = 0x0100  # required by the recursive server; rejected by root/TLD/auth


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


def _read_rrs(packet: bytes, offset: int, count: int) -> tuple[list[dict], int]:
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
    answers, offset = _read_rrs(packet, offset, ancount)
    authorities, offset = _read_rrs(packet, offset, nscount)
    additionals, offset = _read_rrs(packet, offset, arcount)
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
