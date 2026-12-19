"""Check STUN, TLS and optional authenticated TURN allocations."""

import argparse
import hashlib
import hmac
import ipaddress
from pathlib import Path
import secrets
import socket
import sqlite3
import ssl
import struct
import time

from ice_db import DB_PATH, load_runtime, probe_identity


HEADER = struct.Struct("!HHI12s")
COOKIE = 0x2112A442
TIMEOUT = 2


def attributes(response, transaction):
    if len(response) < HEADER.size:
        raise ValueError("неполный ответ STUN")
    kind, size, cookie, received = HEADER.unpack_from(response)
    if cookie != COOKIE or received != transaction or size != len(response) - HEADER.size or size % 4:
        raise ValueError("некорректный ответ STUN/TURN")
    offset = HEADER.size
    result = []
    while offset < len(response):
        if offset + 4 > len(response):
            raise ValueError("неполный атрибут STUN")
        attribute, size = struct.unpack_from("!HH", response, offset)
        if offset + 4 + size > len(response):
            raise ValueError("неполный атрибут STUN")
        result.append((attribute, response[offset + 4:offset + 4 + size], offset))
        offset += 4 + ((size + 3) & ~3)
    return kind, result


def validate_response(response, transaction):
    kind, values = attributes(response, transaction)
    if kind != 0x0101:
        raise ValueError("неуспешный ответ STUN Binding")
    for kind, value, _ in values:
        size = len(value)
        if kind in (0x0020, 0x0001) and size in (8, 20):
            return
    raise ValueError("ответ STUN не содержит адрес клиента")


def attribute(kind, value):
    return struct.pack("!HH", kind, len(value)) + value + bytes((-len(value)) % 4)


def message(kind, values, identity=None):
    transaction = secrets.token_bytes(12)
    body = b"".join(attribute(name, value) for name, value in values)
    # RFC 5389 MESSAGE-INTEGRITY includes its 24 bytes in the header length.
    header = HEADER.pack(kind, len(body) + (24 if identity else 0), COOKIE, transaction)
    if identity:
        digest = hmac.new(identity.key, header + body, hashlib.sha1).digest()
        body += attribute(0x0008, digest)
    return header + body, transaction


def check_integrity(response, values, identity):
    for kind, value, offset in values:
        if kind == 0x0008 and len(value) == 20:
            prefix = response[:2] + struct.pack("!H", offset + 24 - HEADER.size) + response[4:offset]
            expected = hmac.new(identity.key, prefix, hashlib.sha1).digest()
            if hmac.compare_digest(value, expected):
                return
            break
    raise ValueError("ответ TURN не прошёл проверку MESSAGE-INTEGRITY")


def remaining(deadline):
    budget = min(TIMEOUT, deadline - time.monotonic())
    if budget <= 0:
        raise TimeoutError("истекло общее время диагностики")
    return budget


def exchange(sock, request, transaction, stream, deadline):
    sock.settimeout(remaining(deadline))
    sock.sendall(request)
    if not stream:
        response = sock.recv(65535)
    else:
        def read_exact(size):
            chunks = []
            while size:
                sock.settimeout(remaining(deadline))
                data = sock.recv(size)
                if not data:
                    raise ValueError("неполный ответ STUN/TURN")
                chunks.append(data)
                size -= len(data)
            return b"".join(chunks)

        header = read_exact(HEADER.size)
        response = header + read_exact(HEADER.unpack(header)[1])
    return response, attributes(response, transaction)


def check_turn(sock, identity, stream, deadline):
    request, transaction = message(0x0003, [(0x0019, b"\x11\0\0\0")])
    _, (kind, values) = exchange(sock, request, transaction, stream, deadline)
    challenge = {name: value for name, value, _ in values}
    error = challenge.get(0x0009, b"")
    if kind != 0x0113 or len(error) < 4 or error[2:4] != b"\x04\x01":
        raise ValueError("TURN не запросил авторизацию Allocate")
    realm = challenge.get(0x0014, b"")
    nonce = challenge.get(0x0015, b"")
    if realm != identity.realm.encode() or not nonce:
        raise ValueError("TURN realm или nonce не соответствует настройкам БД")
    auth = [(0x0006, identity.username.encode()), (0x0014, realm), (0x0015, nonce)]
    request, transaction = message(0x0003, [(0x0019, b"\x11\0\0\0"), (0x000D, struct.pack("!I", 60))] + auth, identity)
    response, (kind, values) = exchange(sock, request, transaction, stream, deadline)
    if kind != 0x0103:
        raise ValueError("авторизованный TURN Allocate отклонён")
    check_integrity(response, values, identity)
    relayed = next((value for name, value, _ in values if name == 0x0016), b"")
    if len(relayed) not in (8, 20) or relayed[:2] not in (b"\0\x01", b"\0\x02") or len(relayed) != (8 if relayed[1] == 1 else 20):
        raise ValueError("TURN не выдал адрес relay")
    port = struct.unpack("!H", relayed[2:4])[0] ^ (COOKIE >> 16)
    mask = struct.pack("!I", COOKIE) + transaction
    address = ipaddress.ip_address(bytes(value ^ mask[i] for i, value in enumerate(relayed[4:])))
    if port == 0 or address.is_unspecified or address.is_multicast:
        raise ValueError("TURN выдал недопустимый адрес relay")
    # Release the health allocation immediately instead of consuming quota.
    request, transaction = message(0x0004, [(0x000D, struct.pack("!I", 0))] + auth, identity)
    response, (kind, values) = exchange(sock, request, transaction, stream, deadline)
    if kind != 0x0104:
        raise ValueError("TURN не освободил диагностическую allocation")
    check_integrity(response, values, identity)


def probe(address, server_name, port, transport, identity=None, deadline=None):
    deadline = time.monotonic() + 10 if deadline is None else deadline
    request, transaction = message(0x0001, [])

    def check(sock):
        response, _ = exchange(sock, request, transaction, transport != "UDP", deadline)
        validate_response(response, transaction)
        if identity is not None:
            check_turn(sock, identity, transport != "UDP", deadline)

    if transport == "UDP":
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(remaining(deadline))
            sock.connect((address, port))
            check(sock)
        return

    with socket.create_connection((address, port), timeout=remaining(deadline)) as sock:
        if transport == "TLS":
            context = ssl.create_default_context()
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            with context.wrap_socket(sock, server_hostname=server_name) as secured:
                check(secured)
        else:
            check(sock)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("host", nargs="?")
    cli.add_argument("port", nargs="?", type=int)
    cli.add_argument("--udp-port", type=int, help="основной UDP-порт, по умолчанию совпадает с TLS")
    cli.add_argument("--turn-port", type=int, help="plain TURN TCP/UDP порт")
    cli.add_argument("--local", action="store_true", help="взять имя TLS из БД и проверить loopback")
    cli.add_argument("--auth", action="store_true", help="проверить TURN Allocate с ключом из локальной БД")
    cli.add_argument("--database", type=Path, default=DB_PATH)
    args = cli.parse_args()
    if args.local == bool(args.host) or any(port is not None and not 1 <= port <= 65535 for port in (args.port, args.udp_port, args.turn_port)):
        cli.error("укажите имя сервера и порт или --local")
    try:
        settings = load_runtime(args.database) if args.local or args.auth else None
        identity = probe_identity(args.database) if args.auth else None
        host = settings.domain if args.local else args.host
        tls_port = args.port or (settings.tls_port if args.local else 443)
        turn_port = args.turn_port or (settings.turn_port if args.local else 3478)
        udp_port = args.udp_port or tls_port
        addresses = socket.getaddrinfo("127.0.0.1" if args.local else host, None, socket.AF_INET)
        address = addresses[0][4][0]
    except (OSError, ValueError, sqlite3.Error) as exc:
        cli.exit(1, f"DNS/настройки: {exc}\n")
    print(f"Адрес: {address}")

    failed = False
    deadline = time.monotonic() + 10
    for port, transport in dict.fromkeys(((tls_port, "TLS"), (udp_port, "UDP"), (turn_port, "TCP"), (turn_port, "UDP"))):
        try:
            probe(address, host, port, transport, identity, deadline)
            print(f"{port}/{transport}: OK (STUN Binding{' + TURN Allocate/Release' if identity else ''})")
        except (OSError, ValueError) as exc:
            print(f"{port}/{transport}: FAIL ({exc})")
            failed = True

    if not args.local:
        print("Для проверки передачи relay выполните звонок с обязательным relay и проверьте выбранную пару ICE.")
    raise SystemExit(int(failed))


if __name__ == "__main__":
    main()
