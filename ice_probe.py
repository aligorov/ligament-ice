"""Check the advertised STUN transports and the TURNS certificate."""

import argparse
import secrets
import socket
import sqlite3
import ssl
import struct

from ice_db import DB_PATH, load


HEADER = struct.Struct("!HHI12s")
COOKIE = 0x2112A442
TIMEOUT = 2


def validate_response(response, transaction):
    if len(response) < HEADER.size:
        raise ValueError("неполный ответ STUN")
    kind, size, cookie, received = HEADER.unpack_from(response)
    if (kind, cookie, received) != (0x0101, COOKIE, transaction) or size != len(response) - HEADER.size:
        raise ValueError("некорректный ответ на STUN Binding")
    offset = HEADER.size
    while offset + 4 <= len(response):
        kind, size = struct.unpack_from("!HH", response, offset)
        if offset + 4 + size > len(response):
            break
        if kind in (0x0020, 0x0001) and size in (8, 20):
            return
        offset += 4 + ((size + 3) & ~3)
    raise ValueError("ответ STUN не содержит адрес клиента")


def probe(address, server_name, port, transport):
    transaction = secrets.token_bytes(12)
    request = HEADER.pack(0x0001, 0, COOKIE, transaction)
    if transport == "UDP":
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(TIMEOUT)
            sock.connect((address, port))
            sock.send(request)
            validate_response(sock.recv(65535), transaction)
        return

    def bind(sock):
        sock.sendall(request)
        with sock.makefile("rb") as response:
            header = response.read(HEADER.size)
            if len(header) != HEADER.size:
                raise ValueError("неполный ответ STUN")
            size = HEADER.unpack(header)[1]
            validate_response(header + response.read(size), transaction)

    with socket.create_connection((address, port), timeout=TIMEOUT) as sock:
        if transport == "TLS":
            context = ssl.create_default_context()
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            with context.wrap_socket(sock, server_hostname=server_name) as secured:
                bind(secured)
        else:
            bind(sock)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("host", nargs="?")
    cli.add_argument("port", nargs="?", type=int, default=443)
    cli.add_argument("--local", action="store_true", help="взять имя TLS из БД и проверить loopback")
    args = cli.parse_args()
    if args.local == bool(args.host) or not 1 <= args.port <= 65535:
        cli.error("укажите имя сервера и порт или --local")
    try:
        host = load(DB_PATH)[0] if args.local else args.host
        addresses = socket.getaddrinfo("127.0.0.1" if args.local else host, None, socket.AF_INET)
        address = addresses[0][4][0]
    except (OSError, ValueError, sqlite3.Error) as exc:
        cli.exit(1, f"DNS/настройки: {exc}\n")
    print(f"Адрес: {address}")

    failed = False
    for port, transport in dict.fromkeys(((args.port, "TLS"), (args.port, "UDP"), (3478, "TCP"), (3478, "UDP"))):
        try:
            probe(address, host, port, transport)
            print(f"{port}/{transport}: OK (STUN Binding)")
        except (OSError, ValueError) as exc:
            print(f"{port}/{transport}: FAIL ({exc})")
            failed = True

    if not args.local:
        print("Для проверки TURN relay выполните звонок с обязательным relay и проверьте выбранную пару ICE.")
    raise SystemExit(int(failed))


if __name__ == "__main__":
    main()
