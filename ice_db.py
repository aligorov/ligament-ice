#!/usr/bin/env python3
"""Manage the local SQLite configuration and Coturn long-term credential key."""

import argparse
import base64
from contextlib import closing
from dataclasses import dataclass, field
import getpass
import hashlib
import hmac
import ipaddress
import os
from pathlib import Path
import re
import sqlite3
import sys
import time


DB_PATH = Path("/var/lib/ligament-ice/ice.sqlite3")

DEFAULTS = {"auth_mode": "static", "user_quota": 128, "total_quota": 1024,
            "max_bps": 1_000_000, "bps_capacity": 125_000_000,
            "tls_port": 443, "turn_port": 3478}


@dataclass(frozen=True)
class RuntimeSettings:
    domain: str
    email: str
    external_ip: str
    username: str
    auth_mode: str = "static"
    user_quota: int = 128
    total_quota: int = 1024
    max_bps: int = 1_000_000
    bps_capacity: int = 125_000_000
    tls_port: int = 443
    turn_port: int = 3478


@dataclass(frozen=True)
class ProbeIdentity:
    username: str
    realm: str
    key: bytes = field(repr=False)

# Coturn's SQLite tables must exist before its read-only mount starts.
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


def validate_runtime(options):
    if options["auth_mode"] not in ("static", "rest"):
        raise ValueError("неизвестный режим TURN authentication")
    for name, maximum in (("user_quota", 100_000), ("total_quota", 100_000),
                          ("max_bps", 4_294_967_295), ("bps_capacity", 4_294_967_295),
                          ("tls_port", 65535), ("turn_port", 65535)):
        value = options[name]
        if type(value) is not int or not 1 <= value <= maximum:
            raise ValueError(f"недопустимое значение {name}")
    if options["user_quota"] > options["total_quota"] or options["max_bps"] > options["bps_capacity"]:
        raise ValueError("индивидуальный лимит превышает общий")
    if options["tls_port"] == options["turn_port"]:
        raise ValueError("TLS и plain TURN требуют разные слушающие порты")


def configure(path, domain, email, external_ip, username, password, **options):
    validate_settings(domain, email, external_ip)
    unknown = options.keys() - DEFAULTS.keys()
    if unknown:
        raise ValueError("неизвестная настройка ICE")
    options = DEFAULTS | options
    validate_runtime(options)
    if not re.fullmatch(r"[A-Za-z0-9_.@-]{1,128}", username):
        raise ValueError("имя TURN должно содержать 1–128 ASCII-букв, цифр или символов _.@-")
    minimum, maximum = (32, 1024) if options["auth_mode"] == "rest" else (16, 256)
    if not isinstance(password, str) or not re.fullmatch(r"[!-~]{%d,%d}" % (minimum, maximum), password):
        raise ValueError(f"секрет TURN должен содержать {minimum}–{maximum} печатных ASCII-символов без пробелов")

    os.close(os.open(path, os.O_WRONLY | os.O_CREAT, 0o640))
    os.chmod(path, 0o640)
    with closing(sqlite3.connect(path)) as db, db:
        db.executescript("BEGIN IMMEDIATE;\n" + SCHEMA)
        columns = {row[1] for row in db.execute("PRAGMA table_info(ice_config)")}
        # These names and defaults are fixed application constants, not CLI input.
        for name, default in DEFAULTS.items():
            if name not in columns:
                declaration = "TEXT NOT NULL DEFAULT 'static'" if name == "auth_mode" else f"INTEGER NOT NULL DEFAULT {default}"
                db.execute(f"ALTER TABLE ice_config ADD COLUMN {name} {declaration}")
        previous = db.execute("SELECT domain, username FROM ice_config WHERE id=1").fetchone()
        if previous and previous != (domain, username):
            db.execute("DELETE FROM turnusers_lt WHERE realm=? AND name=?", previous)
        for realm in {domain, previous[0] if previous else domain}:
            db.execute("DELETE FROM turn_secret WHERE realm=?", (realm,))
        if options["auth_mode"] == "rest":
            db.execute("DELETE FROM turnusers_lt WHERE realm=? AND name=?", (domain, username))
            db.execute("INSERT INTO turn_secret (realm, value) VALUES (?, ?)", (domain, password))
        else:
            key = hashlib.md5(f"{username}:{domain}:{password}".encode(), usedforsecurity=False).hexdigest()
            db.execute("""INSERT INTO turnusers_lt (realm, name, hmackey) VALUES (?, ?, ?)
                ON CONFLICT (realm, name) DO UPDATE SET hmackey=excluded.hmackey""", (domain, username, key))
        db.execute("""INSERT INTO ice_config (id, domain, acme_email, external_ip, username) VALUES (1, ?, ?, ?, ?)
            ON CONFLICT (id) DO UPDATE SET domain=excluded.domain, acme_email=excluded.acme_email,
            external_ip=excluded.external_ip, username=excluded.username""", (domain, email, external_ip, username))
        for name, value in options.items():
            db.execute(f"UPDATE ice_config SET {name}=? WHERE id=1", (value,))


def load_rest_secret(db, domain):
    secrets = db.execute("SELECT value FROM turn_secret WHERE realm=?", (domain,)).fetchall()
    if len(secrets) != 1 or not re.fullmatch(r"[!-~]{32,1024}", secrets[0][0] or ""):
        raise ValueError("в БД отсутствует корректный общий секрет TURN REST")
    return secrets[0][0]


def load_runtime(path):
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        db.row_factory = sqlite3.Row
        row = db.execute("SELECT * FROM ice_config WHERE id=1").fetchone()
        if row is None:
            raise ValueError("в БД отсутствует конфигурация ICE")
        options = {name: row[name] if name in row.keys() else default for name, default in DEFAULTS.items()}
        validate_runtime(options)
        domain, email, external_ip, username = row["domain"], row["acme_email"], row["external_ip"], row["username"]
        if options["auth_mode"] == "rest":
            load_rest_secret(db, domain)
        else:
            key = db.execute("SELECT hmackey FROM turnusers_lt WHERE realm=? AND name=?", (domain, username)).fetchone()
            if key is None or not re.fullmatch(r"[0-9a-f]{32}", key[0] or ""):
                raise ValueError("в БД отсутствует настроенная учётная запись TURN")
    validate_settings(domain, email, external_ip)
    if not re.fullmatch(r"[A-Za-z0-9_.@-]{1,128}", username):
        raise ValueError("в БД некорректное имя TURN")
    return RuntimeSettings(domain, email, external_ip, username, **options)


def load(path):
    settings = load_runtime(path)
    return settings.domain, settings.email, settings.external_ip


def probe_identity(path, now=None):
    settings = load_runtime(path)
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        if settings.auth_mode == "static":
            row = db.execute("SELECT hmackey FROM turnusers_lt WHERE realm=? AND name=?",
                             (settings.domain, settings.username)).fetchone()
            return ProbeIdentity(settings.username, settings.domain, bytes.fromhex(row[0]))
        secret = load_rest_secret(db, settings.domain)
    username = f"{int(time.time() if now is None else now) + 60}:ice-health"
    password = base64.b64encode(hmac.new(secret.encode(), username.encode(), hashlib.sha1).digest()).decode()
    key = hashlib.md5(f"{username}:{settings.domain}:{password}".encode(), usedforsecurity=False).digest()
    return ProbeIdentity(username, settings.domain, key)


def print_core_connection(path, show_secret):
    if show_secret and not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise ValueError("для показа секрета откройте интерактивный терминал")
    settings = load_runtime(path)
    secret = None
    if show_secret and settings.auth_mode == "rest":
        with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
            secret = load_rest_secret(db, settings.domain)
    print(f"Адрес ICE: {settings.domain}")
    print(f"Режим: {'TURN REST' if settings.auth_mode == 'rest' else 'Логин и пароль'}")
    print(f"Порт TURN: {settings.turn_port}")
    print(f"Порт TLS: {settings.tls_port}")
    if settings.auth_mode == "rest":
        print("Общий секрет:", secret or "скрыт (параметр --show-secret)")
    else:
        print(f"Логин: {settings.username}")
        print("Пароль: используйте исходный пароль TURN")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    sub = cli.add_subparsers(dest="command", required=True)
    write = sub.add_parser("configure")
    write.add_argument("database", type=Path)
    write.add_argument("--domain", required=True)
    write.add_argument("--email", required=True)
    write.add_argument("--external-ip", default="")
    write.add_argument("--username", default="ligament")
    write.add_argument("--auth-mode", choices=("static", "rest"), default="static")
    for name, default in DEFAULTS.items():
        if name != "auth_mode":
            write.add_argument("--" + name.replace("_", "-"), type=int, default=default)
    for name in ("coturn", "certbot"):
        read = sub.add_parser(name)
        read.add_argument("database", type=Path, nargs="?", default=DB_PATH)
    core = sub.add_parser("core", help="показать поля подключения в Ligament Core")
    core.add_argument("database", type=Path, nargs="?", default=DB_PATH)
    core.add_argument("--show-secret", action="store_true", help="показать общий секрет TURN REST в терминале")
    args = cli.parse_args()

    try:
        if args.command == "configure":
            if not sys.stdin.isatty():
                raise ValueError("введите пароль TURN через интерактивный терминал")
            prompt = "Общий секрет TURN REST" if args.auth_mode == "rest" else "Пароль TURN"
            password = getpass.getpass(prompt + ": ")
            if getpass.getpass("Повторите секрет TURN: ") != password:
                raise ValueError("пароли не совпадают")
            options = {name: getattr(args, name) for name in DEFAULTS}
            configure(args.database, args.domain, args.email, args.external_ip, args.username, password, **options)
            print("Настройки и ключ TURN сохранены в БД")
        elif args.command == "core":
            print_core_connection(args.database, args.show_secret)
        else:
            settings = load_runtime(args.database)
            if args.command == "certbot":
                print(settings.domain, settings.email)
            else:
                print(settings.domain, settings.external_ip or "-", settings.auth_mode, settings.user_quota,
                      settings.total_quota, settings.max_bps, settings.bps_capacity, settings.tls_port, settings.turn_port)
    except (ValueError, OSError, sqlite3.Error) as exc:
        cli.exit(1, f"ICE: {exc}\n")


if __name__ == "__main__":
    main()
