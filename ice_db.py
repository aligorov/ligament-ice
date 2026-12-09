"""Manage the local SQLite configuration and Coturn long-term credential key."""

import argparse
from contextlib import closing
import getpass
import hashlib
import ipaddress
import os
from pathlib import Path
import re
import sqlite3
import sys


DB_PATH = Path("/var/lib/ligament-ice/ice.sqlite3")

# The SQLite tables queried by Coturn 4.6.2 must exist before its read-only mount starts.
SCHEMA = """
    CREATE TABLE IF NOT EXISTS ice_config (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        domain TEXT NOT NULL, acme_email TEXT NOT NULL,
        external_ip TEXT NOT NULL, username TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS turnusers_lt (
        realm varchar(127) DEFAULT '', name varchar(512), hmackey char(128),
        PRIMARY KEY (realm, name)
    );
    CREATE TABLE IF NOT EXISTS turn_secret (
        realm varchar(127) DEFAULT '', value varchar(127), PRIMARY KEY (realm, value)
    );
    CREATE TABLE IF NOT EXISTS allowed_peer_ip (
        realm varchar(127) DEFAULT '', ip_range varchar(256), PRIMARY KEY (realm, ip_range)
    );
    CREATE TABLE IF NOT EXISTS denied_peer_ip (
        realm varchar(127) DEFAULT '', ip_range varchar(256), PRIMARY KEY (realm, ip_range)
    );
    CREATE TABLE IF NOT EXISTS turn_origin_to_realm (
        origin varchar(127), realm varchar(127), PRIMARY KEY (origin)
    );
    CREATE TABLE IF NOT EXISTS turn_realm_option (
        realm varchar(127) DEFAULT '', opt varchar(32), value varchar(128), PRIMARY KEY (realm, opt)
    );
    CREATE TABLE IF NOT EXISTS oauth_key (
        kid varchar(128), ikm_key varchar(256), timestamp bigint DEFAULT 0,
        lifetime integer DEFAULT 0, as_rs_alg varchar(64) DEFAULT '', realm varchar(127) DEFAULT '',
        PRIMARY KEY (kid)
    );
    CREATE TABLE IF NOT EXISTS admin_user (
        name varchar(32), realm varchar(127), password varchar(127), PRIMARY KEY (name)
    );
"""


def validate_settings(domain, email, external_ip):
    labels = domain.split(".")
    if domain != domain.lower() or not 3 <= len(domain) <= 127 or len(labels) < 2:
        raise ValueError("укажите полное DNS-имя в нижнем регистре")
    if any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels):
        raise ValueError("DNS-имя содержит недопустимый компонент")
    if len(email) > 254 or not re.fullmatch(r"[A-Za-z0-9_.+%-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+", email):
        raise ValueError("укажите корректный адрес ACME email")
    if external_ip:
        try:
            # Coturn принимает public_ip или public_ip/private_ip для NAT 1:1.
            addresses = external_ip.split("/")
            if len(addresses) > 2:
                raise ValueError
            for address in addresses:
                ipaddress.IPv4Address(address)
        except ValueError as exc:
            raise ValueError("внешний адрес должен быть IPv4 или парой публичный IPv4/локальный IPv4") from exc


def configure(path, domain, email, external_ip, username, password):
    validate_settings(domain, email, external_ip)
    if not re.fullmatch(r"[A-Za-z0-9_.@-]{1,128}", username):
        raise ValueError("имя TURN должно содержать 1–128 ASCII-букв, цифр или символов _.@-")
    if not re.fullmatch(r"[!-~]{16,256}", password):
        raise ValueError("пароль TURN должен содержать 16–256 печатных ASCII-символов без пробелов")

    os.close(os.open(path, os.O_WRONLY | os.O_CREAT, 0o640))
    os.chmod(path, 0o640)
    # Формат ключа long-term credentials, используемый Coturn.
    key = hashlib.md5(f"{username}:{domain}:{password}".encode(), usedforsecurity=False).hexdigest()
    with closing(sqlite3.connect(path)) as db, db:
        db.executescript("BEGIN IMMEDIATE;\n" + SCHEMA)
        previous = db.execute("SELECT domain, username FROM ice_config WHERE id=1").fetchone()
        if previous and previous != (domain, username):
            db.execute("DELETE FROM turnusers_lt WHERE realm=? AND name=?", previous)
        db.execute("""INSERT INTO turnusers_lt (realm, name, hmackey) VALUES (?, ?, ?)
            ON CONFLICT (realm, name) DO UPDATE SET hmackey=excluded.hmackey""", (domain, username, key))
        db.execute("""INSERT INTO ice_config (id, domain, acme_email, external_ip, username) VALUES (1, ?, ?, ?, ?)
            ON CONFLICT (id) DO UPDATE SET domain=excluded.domain, acme_email=excluded.acme_email,
            external_ip=excluded.external_ip, username=excluded.username""", (domain, email, external_ip, username))


def load(path):
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        row = db.execute("""SELECT c.domain, c.acme_email, c.external_ip, u.hmackey
            FROM ice_config c JOIN turnusers_lt u ON u.realm=c.domain AND u.name=c.username
            WHERE c.id=1""").fetchone()
    if row is None or not re.fullmatch(r"[0-9a-f]{32}", row[3] or ""):
        raise ValueError("в БД отсутствует настроенная учётная запись TURN")
    domain, email, external_ip, _ = row
    validate_settings(domain, email, external_ip)
    return domain, email, external_ip


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    sub = cli.add_subparsers(dest="command", required=True)
    write = sub.add_parser("configure")
    write.add_argument("database", type=Path)
    write.add_argument("--domain", required=True)
    write.add_argument("--email", required=True)
    write.add_argument("--external-ip", default="")
    write.add_argument("--username", default="ligament")
    for name in ("coturn", "certbot"):
        read = sub.add_parser(name)
        read.add_argument("database", type=Path, nargs="?", default=DB_PATH)
    args = cli.parse_args()

    try:
        if args.command == "configure":
            if not sys.stdin.isatty():
                raise ValueError("введите пароль TURN через интерактивный терминал")
            password = getpass.getpass("Пароль TURN: ")
            if getpass.getpass("Повторите пароль TURN: ") != password:
                raise ValueError("пароли не совпадают")
            configure(args.database, args.domain, args.email, args.external_ip, args.username, password)
            print("Настройки и ключ TURN сохранены в БД")
        else:
            domain, email, external_ip = load(args.database)
            print(domain, email if args.command == "certbot" else external_ip)
    except (ValueError, OSError, sqlite3.Error) as exc:
        cli.exit(1, f"ICE: {exc}\n")


if __name__ == "__main__":
    main()
