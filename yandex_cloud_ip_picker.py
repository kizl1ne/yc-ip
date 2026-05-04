#!/usr/bin/env python3
"""
Reserve a Yandex Cloud static IPv4 address, keep it only if it belongs to
one of the allowed CIDR ranges, otherwise delete the address created by this
run.

This script uses the official `yc` CLI. It intentionally requires a bounded
--max-attempts value and does not cycle through clouds to exhaust provider
quotas.

Examples:
  python yandex_cloud_ip_picker.py --folder-id b1g...

  python yandex_cloud_ip_picker.py ^
    --create-cloud ^
    --organization-id bpf... ^
    --billing-account-id dn2... ^
    --delete-created-cloud-on-miss
"""

from __future__ import annotations

import argparse
import getpass
import ipaddress
import json
import os
import re
import secrets
import shutil
import sqlite3
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


DEFAULT_CIDRS = (
    "84.201.188.0/23",
    "84.201.184.0/22",  
    "84.201.128.0/18",
    "158.160.0.0/16",
)

DEFAULT_ZONE = "ru-central1-a"
DEFAULT_FOLDER_NAME = "default"
AUTO_DETECT_TIMEOUT_SECONDS = 10
ATTEMPTS_PER_CLOUD = 8
MAX_ATTEMPTS_CAP = 8
RESTART_DELAY_SECONDS = 30 * 60
DEFAULT_RETRY_DELAY_SECONDS = 0
DEFAULT_QUOTA_RETRY_DELAY_SECONDS = 300
DEFAULT_DELETE_AFTER = "0s"
DEFAULT_ENV_FILE = Path(__file__).with_name(".env")
DEFAULT_DB_FILE = Path(__file__).with_name("yc_ip_picker.sqlite3")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
VERBOSE = False


@dataclass
class CreatedState:
    cloud_id: str | None = None
    cloud_name: str | None = None
    folder_id: str | None = None
    folder_name: str | None = None
    kept_address_id: str | None = None
    kept_address_name: str | None = None
    kept_ip: str | None = None
    pending_address_id: str | None = None
    pending_address_name: str | None = None
    pending_ip: str | None = None
    pending_attempt: int | None = None
    attempts_completed: int = 0
    deleted_address_ids: list[str] = field(default_factory=list)


@dataclass
class AccountRecord:
    id: int
    name: str
    yc_token: str
    billing_account_id: str | None
    organization_id: str | None
    profile: str | None


class CliError(RuntimeError):
    pass


def now_ts() -> int:
    return int(time.time())


def vprint(*args: Any, **kwargs: Any) -> None:
    if VERBOSE:
        print(*args, **kwargs)


def resource_name(name: str | None, resource_id: str | None) -> str:
    return name or resource_id or "<без имени>"


def default_cloud_name() -> str:
    return time.strftime("yc-%Y%m%d%H%M%S", time.localtime())


def is_not_found_or_deleting(message: str) -> bool:
    lower = message.lower()
    return (
        "not found" in lower
        or "notfound" in lower
        or "not exist" in lower
        or "already" in lower
        or "currently being deleted" in lower
        or "is being deleted" in lower
        or "scheduled for deletion" in lower
    )


def is_cloud_quota_error(message: str) -> bool:
    lower = message.lower()
    return "cloud creation quota exceeded" in lower or ("resourceexhausted" in lower and "cloud" in lower)


def is_transient_yc_error(message: str) -> bool:
    lower = message.lower()
    markers = (
        "context deadline exceeded",
        "deadline exceeded",
        "cancelled received from server",
        "canceled desc = cancelled",
        "code = canceled",
        "code = cancelled",
        "error dialing endpoint",
        "temporarily unavailable",
        "service unavailable",
        "gateway timeout",
        "connection timed out",
        "connection reset",
        "connection refused",
        "i/o timeout",
        "tls handshake timeout",
        "network is unreachable",
        "no such host",
        "cannot connect",
        "quota limit",
        "rate exceeded",
        "permission denied to create external address",
        "не ответила за",
    )
    return any(marker in lower for marker in markers)


def is_saved_resource_missing_error(message: str, state: CreatedState) -> bool:
    lower = message.lower()
    if "not found" not in lower and "notfound" not in lower:
        return False
    return (
        (bool(state.folder_id) and "folder" in lower)
        or (bool(state.cloud_id) and "cloud" in lower)
    )


def concise_error(message: str) -> str:
    text = message.strip()
    timeout = re.match(r"Команда yc не ответила за (\d+) сек\.", text)
    if timeout:
        return f"Yandex Cloud CLI не ответил за {timeout.group(1)} сек."

    text = re.sub(r"^Команда завершилась с кодом \d+:\s*", "", text).strip()
    for line in (line.strip() for line in text.splitlines()):
        if not line:
            continue
        if line.startswith("client-") or line.startswith("Use ") or line.startswith("If "):
            continue
        if line.startswith("ERROR: "):
            return line.removeprefix("ERROR: ").strip()
        return line
    return text or "неизвестная ошибка"


def translate_argparse_message(message: str) -> str:
    if message == "one of the arguments --folder-id --create-cloud is required":
        return "нужно указать один из аргументов: --folder-id или --create-cloud"

    expected_one = re.fullmatch(r"argument ([^:]+): expected one argument", message)
    if expected_one:
        return f"аргумент {expected_one.group(1)} требует значение"

    invalid_int = re.fullmatch(r"argument ([^:]+): invalid int value: '(.+)'", message)
    if invalid_int:
        return f"аргумент {invalid_int.group(1)} должен быть целым числом, получено: {invalid_int.group(2)!r}"

    conflict = re.fullmatch(r"argument ([^:]+): not allowed with argument ([^:]+)", message)
    if conflict:
        return f"аргумент {conflict.group(1)} нельзя использовать вместе с {conflict.group(2)}"

    if message.startswith("unrecognized arguments: "):
        return "неизвестные аргументы: " + message.removeprefix("unrecognized arguments: ")

    return message


class RussianArgumentParser(argparse.ArgumentParser):
    def format_usage(self) -> str:
        return super().format_usage().replace("usage:", "использование:")

    def format_help(self) -> str:
        return super().format_help().replace("usage:", "использование:")

    def error(self, message: str) -> None:
        self.print_usage(sys.stderr)
        self.exit(2, f"{self.prog}: ошибка: {translate_argparse_message(message)}\n")


def command_line(cmd: list[str]) -> str:
    return subprocess.list2cmdline(cmd) if os.name == "nt" else " ".join(cmd)


def redacted_command(cmd: list[str]) -> list[str]:
    redacted: list[str] = []
    hide_next = False
    for item in cmd:
        if hide_next:
            redacted.append("<hidden>")
            hide_next = False
            continue
        if item == "--token":
            redacted.append(item)
            hide_next = True
            continue
        if item.startswith("--token="):
            redacted.append("--token=<hidden>")
            continue
        redacted.append(item)
    return redacted


def die(message: str, code: int = 2) -> None:
    print(f"ОШИБКА: {message}", file=sys.stderr)
    raise SystemExit(code)


def resolve_yc(yc_bin: str) -> str:
    found = shutil.which(yc_bin)
    if found:
        return found

    path = Path(yc_bin)
    if path.exists():
        return str(path)

    die(f"`{yc_bin}` не найден. Сначала установите и настройте Yandex Cloud CLI.")
    raise AssertionError("unreachable")


def load_env_file(path: Path) -> None:
    if not path.exists():
        return
    if not path.is_file():
        raise CliError(f"Путь к .env не является файлом: {path}")

    for line_number, raw_line in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].lstrip()
        if "=" not in line:
            raise CliError(f"Некорректная строка .env {line_number}: ожидается формат KEY=value")

        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
            raise CliError(f"Некорректное имя переменной в .env на строке {line_number}: {key}")
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        os.environ[key] = value

    vprint(f"Загружен файл окружения: {path}")


def get_yc_token_from_env() -> str | None:
    return os.environ.get("YC_TOKEN") or os.environ.get("YC_OAUTH_TOKEN") or None


def first_env(names: tuple[str, ...]) -> tuple[str, str] | None:
    for name in names:
        value = os.environ.get(name)
        if value and value.strip():
            return name, value.strip()
    return None


def env_flag(name: str) -> bool:
    value = os.environ.get(name, "").strip().lower()
    return value in {"1", "true", "yes", "y", "on", "да"}


def set_arg_from_env(args: argparse.Namespace, attr: str, names: tuple[str, ...]) -> None:
    if getattr(args, attr):
        return
    found = first_env(names)
    if found:
        name, value = found
        setattr(args, attr, value)
        vprint(f"Параметр {attr.replace('_', '-')} взят из переменной {name}.")


def apply_env_defaults(args: argparse.Namespace) -> None:
    set_arg_from_env(args, "folder_id", ("YC_FOLDER_ID", "FOLDER_ID"))
    set_arg_from_env(args, "organization_id", ("YC_ORGANIZATION_ID", "ORGANIZATION_ID"))
    set_arg_from_env(args, "billing_account_id", ("YC_BILLING_ACCOUNT_ID", "BILLING_ACCOUNT_ID"))
    set_arg_from_env(args, "profile", ("YC_PROFILE",))

    zone = first_env(("YC_ZONE", "ZONE"))
    if zone and args.zone == DEFAULT_ZONE:
        name, value = zone
        args.zone = value
        vprint(f"Параметр zone взят из переменной {name}.")

    if not args.folder_id and not args.create_cloud and env_flag("YC_CREATE_CLOUD"):
        args.create_cloud = True
        vprint("Режим создания облака включен переменной YC_CREATE_CLOUD.")


def connect_progress_db(path: Path) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            status TEXT NOT NULL,
            mode TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL,
            max_attempts INTEGER NOT NULL,
            zone TEXT NOT NULL,
            cidrs_json TEXT NOT NULL,
            cloud_id TEXT,
            cloud_name TEXT,
            folder_id TEXT,
            folder_name TEXT,
            kept_address_id TEXT,
            kept_address_name TEXT,
            kept_ip TEXT,
            pending_address_id TEXT,
            pending_address_name TEXT,
            pending_ip TEXT,
            pending_attempt INTEGER,
            attempts_completed INTEGER NOT NULL DEFAULT 0,
            deleted_address_ids_json TEXT NOT NULL DEFAULT '[]',
            last_error TEXT,
            cloud_delete_requested_at INTEGER,
            cloud_delete_error TEXT
        )
        """
    )
    ensure_progress_schema(conn)
    ensure_accounts_schema(conn)
    conn.commit()
    return conn


def ensure_progress_schema(conn: sqlite3.Connection) -> None:
    columns = {
        str(row["name"])
        for row in conn.execute("PRAGMA table_info(runs)").fetchall()
    }
    if "cloud_delete_requested_at" not in columns:
        conn.execute("ALTER TABLE runs ADD COLUMN cloud_delete_requested_at INTEGER")
    if "cloud_delete_error" not in columns:
        conn.execute("ALTER TABLE runs ADD COLUMN cloud_delete_error TEXT")
    if "account_db_id" not in columns:
        conn.execute("ALTER TABLE runs ADD COLUMN account_db_id INTEGER")
    if "account_name" not in columns:
        conn.execute("ALTER TABLE runs ADD COLUMN account_name TEXT")


def ensure_accounts_schema(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS accounts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            yc_token TEXT NOT NULL,
            billing_account_id TEXT,
            organization_id TEXT,
            profile TEXT,
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL
        )
        """
    )


def reset_running_progress(conn: sqlite3.Connection) -> None:
    ts = now_ts()
    cur = conn.execute(
        "UPDATE runs SET status = 'abandoned', updated_at = ? WHERE status = 'running'",
        (ts,),
    )
    conn.commit()
    if cur.rowcount:
        vprint(f"Сброшен активный прогресс: {cur.rowcount} запуск(ов).")


def abandon_progress(conn: sqlite3.Connection, run_id: int, reason: str) -> None:
    conn.execute(
        """
        UPDATE runs
        SET status = 'abandoned',
            updated_at = ?,
            last_error = ?
        WHERE id = ?
        """,
        (now_ts(), reason, run_id),
    )
    conn.commit()


def load_active_progress(conn: sqlite3.Connection) -> sqlite3.Row | None:
    return conn.execute(
        "SELECT * FROM runs WHERE status = 'running' ORDER BY id DESC LIMIT 1"
    ).fetchone()


def row_to_account(row: sqlite3.Row) -> AccountRecord:
    return AccountRecord(
        id=int(row["id"]),
        name=str(row["name"]),
        yc_token=str(row["yc_token"]),
        billing_account_id=row["billing_account_id"],
        organization_id=row["organization_id"],
        profile=row["profile"],
    )


def load_accounts(conn: sqlite3.Connection) -> list[AccountRecord]:
    rows = conn.execute("SELECT * FROM accounts ORDER BY id").fetchall()
    return [row_to_account(row) for row in rows]


def get_account_by_id(conn: sqlite3.Connection, account_id: int) -> AccountRecord | None:
    row = conn.execute("SELECT * FROM accounts WHERE id = ?", (account_id,)).fetchone()
    if row is None:
        return None
    return row_to_account(row)


def get_account_by_selector(conn: sqlite3.Connection, selector: str) -> AccountRecord | None:
    if selector.isdigit():
        account = get_account_by_id(conn, int(selector))
        if account is not None:
            return account

    row = conn.execute(
        "SELECT * FROM accounts WHERE lower(name) = lower(?)",
        (selector,),
    ).fetchone()
    if row is None:
        return None
    return row_to_account(row)


def prompt_text(prompt: str, *, required: bool = True, secret: bool = False) -> str:
    while True:
        value = input(prompt) if not secret else getpass.getpass(prompt)
        value = value.strip()
        if value or not required:
            return value
        print("Поле не может быть пустым.")


def print_accounts(accounts: list[AccountRecord]) -> None:
    if not accounts:
        print("Сохраненных аккаунтов нет.")
        return

    print("Сохраненные аккаунты:")
    for account in accounts:
        print(f"{account.id}. {account.name}")


def create_account(
    conn: sqlite3.Connection,
    *,
    name: str,
    yc_token: str,
    billing_account_id: str | None,
    organization_id: str | None,
    profile: str | None,
) -> int:
    ts = now_ts()
    cur = conn.execute(
        """
        INSERT INTO accounts (
            name, yc_token, billing_account_id, organization_id, profile, created_at, updated_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            name,
            yc_token,
            billing_account_id or None,
            organization_id or None,
            profile or None,
            ts,
            ts,
        ),
    )
    conn.commit()
    return int(cur.lastrowid)


def prompt_and_create_account(conn: sqlite3.Connection) -> AccountRecord:
    print("Добавление аккаунта Yandex Cloud")
    while True:
        name = prompt_text("Название аккаунта: ")
        exists = conn.execute("SELECT 1 FROM accounts WHERE lower(name) = lower(?)", (name,)).fetchone()
        if exists is None:
            break
        print("Аккаунт с таким названием уже существует. Выберите другое название.")

    yc_token = prompt_text("YC token: ", secret=True)
    billing_account_id = prompt_text("Billing account ID: ", required=False)
    organization_id = prompt_text("Organization ID: ", required=False)
    profile = prompt_text("Профиль yc CLI (можно оставить пустым): ", required=False)
    account_id = create_account(
        conn,
        name=name,
        yc_token=yc_token,
        billing_account_id=billing_account_id,
        organization_id=organization_id,
        profile=profile,
    )
    print(f"Аккаунт `{name}` добавлен.")
    account = get_account_by_id(conn, account_id)
    assert account is not None
    return account


def choose_account_interactively(accounts: list[AccountRecord]) -> AccountRecord:
    print_accounts(accounts)
    while True:
        raw = prompt_text("Выберите аккаунт по номеру: ")
        if not raw.isdigit():
            print("Введите номер аккаунта из списка.")
            continue
        selected_id = int(raw)
        for account in accounts:
            if account.id == selected_id:
                return account
        print("Аккаунт с таким номером не найден.")


def resolve_runtime_account(
    conn: sqlite3.Connection,
    args: argparse.Namespace,
    active_progress: sqlite3.Row | None,
) -> AccountRecord:
    if active_progress is not None and active_progress["account_db_id"]:
        account = get_account_by_id(conn, int(active_progress["account_db_id"]))
        if account is None:
            die("Для незавершенного запуска не найден сохраненный аккаунт. Добавьте его заново через --add-account.")
        return account

    accounts = load_accounts(conn)
    if not accounts:
        return prompt_and_create_account(conn)

    if args.account:
        account = get_account_by_selector(conn, args.account)
        if account is None:
            die(f"Аккаунт `{args.account}` не найден. Посмотрите список через --list-accounts.")
        return account

    if len(accounts) == 1:
        return accounts[0]

    return choose_account_interactively(accounts)


def apply_account_to_args(args: argparse.Namespace, account: AccountRecord) -> None:
    args.selected_account_id = account.id
    args.selected_account_name = account.name
    args.yc_token = account.yc_token
    if not args.billing_account_id and account.billing_account_id:
        args.billing_account_id = account.billing_account_id
    if not args.organization_id and account.organization_id:
        args.organization_id = account.organization_id
    if not args.profile and account.profile:
        args.profile = account.profile


def state_from_progress_row(row: sqlite3.Row) -> CreatedState:
    try:
        deleted_address_ids = json.loads(row["deleted_address_ids_json"] or "[]")
    except json.JSONDecodeError:
        deleted_address_ids = []

    if not isinstance(deleted_address_ids, list):
        deleted_address_ids = []

    return CreatedState(
        cloud_id=row["cloud_id"],
        cloud_name=row["cloud_name"],
        folder_id=row["folder_id"],
        folder_name=row["folder_name"],
        kept_address_id=row["kept_address_id"],
        kept_address_name=row["kept_address_name"],
        kept_ip=row["kept_ip"],
        pending_address_id=row["pending_address_id"],
        pending_address_name=row["pending_address_name"],
        pending_ip=row["pending_ip"],
        pending_attempt=row["pending_attempt"],
        attempts_completed=int(row["attempts_completed"] or 0),
        deleted_address_ids=[str(value) for value in deleted_address_ids],
    )


def apply_progress_to_args(row: sqlite3.Row, args: argparse.Namespace) -> None:
    args.max_attempts = int(row["max_attempts"])
    args.zone = row["zone"]
    try:
        args.cidr = json.loads(row["cidrs_json"])
    except json.JSONDecodeError:
        pass

    if row["mode"] == "create_cloud":
        args.create_cloud = True
        args.folder_id = None
    else:
        args.create_cloud = False
        args.folder_id = row["folder_id"]


def create_progress_run(conn: sqlite3.Connection, args: argparse.Namespace, state: CreatedState) -> int:
    mode = "create_cloud" if args.create_cloud else "folder"
    ts = now_ts()
    cur = conn.execute(
        """
        INSERT INTO runs (
            status, mode, created_at, updated_at, max_attempts, zone, cidrs_json,
            cloud_id, cloud_name, folder_id, folder_name, deleted_address_ids_json,
            account_db_id, account_name
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            "running",
            mode,
            ts,
            ts,
            args.max_attempts,
            args.zone,
            json.dumps(list(args.cidr), ensure_ascii=False),
            state.cloud_id,
            state.cloud_name,
            state.folder_id,
            state.folder_name,
            json.dumps(state.deleted_address_ids, ensure_ascii=False),
            getattr(args, "selected_account_id", None),
            getattr(args, "selected_account_name", None),
        ),
    )
    conn.commit()
    run_id = int(cur.lastrowid)
    vprint(f"Создана запись прогресса SQLite: запуск #{run_id}.")
    return run_id


def save_progress(
    conn: sqlite3.Connection,
    run_id: int,
    state: CreatedState,
    *,
    status: str = "running",
    last_error: str | None = None,
) -> None:
    conn.execute(
        """
        UPDATE runs
        SET status = ?,
            updated_at = ?,
            cloud_id = ?,
            cloud_name = ?,
            folder_id = ?,
            folder_name = ?,
            kept_address_id = ?,
            kept_address_name = ?,
            kept_ip = ?,
            pending_address_id = ?,
            pending_address_name = ?,
            pending_ip = ?,
            pending_attempt = ?,
            attempts_completed = ?,
            deleted_address_ids_json = ?,
            last_error = ?
        WHERE id = ?
        """,
        (
            status,
            now_ts(),
            state.cloud_id,
            state.cloud_name,
            state.folder_id,
            state.folder_name,
            state.kept_address_id,
            state.kept_address_name,
            state.kept_ip,
            state.pending_address_id,
            state.pending_address_name,
            state.pending_ip,
            state.pending_attempt,
            state.attempts_completed,
            json.dumps(state.deleted_address_ids, ensure_ascii=False),
            last_error,
            run_id,
        ),
    )
    conn.commit()


def mark_cloud_delete_requested(conn: sqlite3.Connection, run_id: int, error: str | None = None) -> None:
    conn.execute(
        """
        UPDATE runs
        SET updated_at = ?,
            cloud_delete_requested_at = ?,
            cloud_delete_error = ?
        WHERE id = ?
        """,
        (now_ts(), now_ts(), error, run_id),
    )
    conn.commit()


def mark_cloud_delete_error(conn: sqlite3.Connection, run_id: int, error: str) -> None:
    conn.execute(
        """
        UPDATE runs
        SET updated_at = ?,
            cloud_delete_error = ?
        WHERE id = ?
        """,
        (now_ts(), error, run_id),
    )
    conn.commit()


def cleanup_no_match_clouds(conn: sqlite3.Connection, args: argparse.Namespace) -> None:
    rows = conn.execute(
        """
        SELECT id, cloud_id, cloud_name
        FROM runs
        WHERE status = 'no_match'
          AND mode = 'create_cloud'
          AND cloud_id IS NOT NULL
          AND kept_ip IS NULL
          AND cloud_delete_requested_at IS NULL
        ORDER BY id
        """
    ).fetchall()
    if not rows:
        return

    vprint(f"Найдено старых неудачных облаков для очистки: {len(rows)}.")
    for row in rows:
        run_id = int(row["id"])
        cloud_id = str(row["cloud_id"])
        cloud_name = row["cloud_name"]
        vprint(f"Планирую удаление старого облака из запуска #{run_id}: {cloud_name or '<без имени>'} ({cloud_id})")
        try:
            schedule_cloud_deletion(args, cloud_id, cloud_name)
        except CliError as exc:
            message = str(exc)
            if is_not_found_or_deleting(message):
                mark_cloud_delete_requested(conn, run_id, message)
                continue
            mark_cloud_delete_error(conn, run_id, message)
            vprint(f"Не удалось запланировать удаление {cloud_id}: {message}")
            continue
        mark_cloud_delete_requested(conn, run_id)


def kept_cloud_ids(conn: sqlite3.Connection) -> set[str]:
    return {
        str(row["cloud_id"])
        for row in conn.execute(
            """
            SELECT cloud_id
            FROM runs
            WHERE status = 'completed'
              AND kept_ip IS NOT NULL
              AND cloud_id IS NOT NULL
            """
        ).fetchall()
    }


def cloud_labels(cloud: dict[str, Any]) -> dict[str, str]:
    labels = cloud.get("labels")
    if isinstance(labels, dict):
        return {str(key): str(value) for key, value in labels.items()}
    return {}


def is_managed_cloud(cloud: dict[str, Any], args: argparse.Namespace) -> bool:
    name = cloud.get("name")
    labels = cloud_labels(cloud)
    return (
        labels.get("managed-by") == "yc-"
        or (isinstance(name, str) and name.startswith(f"{args.name_prefix}-"))
    )


def cleanup_managed_clouds_from_cloud_list(
    conn: sqlite3.Connection,
    args: argparse.Namespace,
    *,
    current_cloud_id: str | None = None,
) -> None:
    data = try_run_yc(args, ["resource-manager", "cloud", "list", "--format", "json"])
    if data is None:
        return

    protected = kept_cloud_ids(conn)
    for cloud in yc_list_items(data):
        cloud_id = cloud.get("id")
        cloud_name = cloud.get("name") if isinstance(cloud.get("name"), str) else None
        if not isinstance(cloud_id, str) or not cloud_id:
            continue
        if cloud_id == current_cloud_id or cloud_id in protected or not is_managed_cloud(cloud, args):
            continue

        try:
            schedule_cloud_deletion(args, cloud_id, cloud_name)
        except CliError as exc:
            if is_not_found_or_deleting(str(exc)):
                continue
            vprint(f"Не удалось удалить старое облако {cloud_id}: {exc}")


def cleanup_old_clouds(conn: sqlite3.Connection, args: argparse.Namespace, *, current_cloud_id: str | None = None) -> None:
    cleanup_no_match_clouds(conn, args)
    cleanup_managed_clouds_from_cloud_list(conn, args, current_cloud_id=current_cloud_id)


def run_yc(
    yc_bin: str,
    args: list[str],
    *,
    profile: str | None,
    token: str | None,
    timeout: int,
    expect_json: bool = True,
    confirm_delete: bool = False,
) -> Any:
    cmd = [yc_bin, *args]
    if token:
        cmd.extend(["--token", token])
    if profile:
        cmd.extend(["--profile", profile])

    printed_cmd = command_line(redacted_command(cmd))
    vprint(f"Выполняю команду: {printed_cmd}")
    run_env = os.environ.copy()
    run_env.setdefault("YC_CLI_INITIALIZATION_SILENCE", "true")

    try:
        proc = subprocess.run(
            cmd,
            input=("y\n" if confirm_delete else None),
            text=True,
            capture_output=True,
            timeout=timeout,
            check=False,
            env=run_env,
        )
    except subprocess.TimeoutExpired as exc:
        raise CliError(f"Команда yc не ответила за {timeout} сек.") from exc

    if proc.returncode != 0:
        details = (proc.stderr or proc.stdout or "").strip()
        raise CliError(f"Команда завершилась с кодом {proc.returncode}: {details}")

    stdout = proc.stdout.strip()
    if not expect_json:
        return stdout
    if not stdout:
        return {}

    try:
        return json.loads(stdout)
    except json.JSONDecodeError as exc:
        raise CliError(f"Ожидался JSON-ответ от yc, получено: {stdout[:500]}") from exc


def try_run_yc(
    args: argparse.Namespace,
    yc_args: list[str],
    *,
    expect_json: bool = True,
    use_token: bool = True,
) -> Any | None:
    timeout = min(args.timeout, AUTO_DETECT_TIMEOUT_SECONDS)
    try:
        return run_yc(
            args.yc_bin,
            yc_args,
            profile=args.profile,
            token=args.yc_token if use_token else None,
            timeout=timeout,
            expect_json=expect_json,
        )
    except CliError as exc:
        vprint(f"Не удалось выполнить шаг автоопределения: {exc}")
        return None


def yc_list_items(data: Any) -> list[dict[str, Any]]:
    if isinstance(data, list):
        return [item for item in data if isinstance(item, dict)]

    if isinstance(data, dict):
        for key in ("items", "clouds", "folders", "billing_accounts", "billingAccounts", "organizations"):
            value = data.get(key)
            if isinstance(value, list):
                return [item for item in value if isinstance(item, dict)]

    return []


def get_yc_config_value(args: argparse.Namespace, key: str) -> str | None:
    vprint(f"Пробую определить {key} из настроек yc CLI.")
    value = try_run_yc(args, ["config", "get", key], expect_json=False, use_token=False)
    if not isinstance(value, str):
        return None

    value = value.strip()
    if not value or value.lower() in {"none", "null", "<nil>"}:
        return None
    return value


def find_billing_accounts(args: argparse.Namespace) -> list[dict[str, str | None]]:
    vprint("Пробую найти платежные аккаунты Yandex Cloud.")
    data = try_run_yc(args, ["billing", "account", "list", "--format", "json"])
    accounts: list[dict[str, str | None]] = []

    for account in yc_list_items(data):
        account_id = account.get("id")
        if not isinstance(account_id, str) or not account_id:
            continue
        account_name = account.get("name") if isinstance(account.get("name"), str) else None
        accounts.append({"id": account_id, "name": account_name})

    return accounts


def print_billing_candidates(accounts: list[dict[str, str | None]]) -> None:
    print("Найдено несколько платежных аккаунтов:")
    for account in accounts[:20]:
        account_name = account["name"] or "<без имени>"
        print(f"- billing_account_id={account['id']} | name={account_name}")
    if len(accounts) > 20:
        print(f"... и еще {len(accounts) - 20}")


def auto_select_billing_account(args: argparse.Namespace) -> bool:
    if args.billing_account_id:
        return True

    accounts = find_billing_accounts(args)
    if len(accounts) == 1:
        args.billing_account_id = accounts[0]["id"]
        account_name = accounts[0]["name"] or "<без имени>"
        vprint(f"Платежный аккаунт выбран автоматически: {account_name} ({args.billing_account_id}).")
        return True

    if len(accounts) > 1:
        print_billing_candidates(accounts)
        die("Укажите нужный платежный аккаунт через --billing-account-id или сохраните его в выбранном аккаунте.")

    return False


def find_organizations(args: argparse.Namespace) -> list[dict[str, str | None]]:
    vprint("Пробую найти организации Yandex Cloud.")
    data = try_run_yc(args, ["organization-manager", "organization", "list", "--format", "json"])
    organizations: list[dict[str, str | None]] = []

    for organization in yc_list_items(data):
        organization_id = organization.get("id")
        if not isinstance(organization_id, str) or not organization_id:
            continue
        organization_name = organization.get("name") if isinstance(organization.get("name"), str) else None
        organizations.append({"id": organization_id, "name": organization_name})

    return organizations


def print_organization_candidates(organizations: list[dict[str, str | None]]) -> None:
    print("Найдено несколько организаций:")
    for organization in organizations[:20]:
        organization_name = organization["name"] or "<без имени>"
        print(f"- organization_id={organization['id']} | name={organization_name}")
    if len(organizations) > 20:
        print(f"... и еще {len(organizations) - 20}")


def auto_select_organization(args: argparse.Namespace) -> bool:
    if args.organization_id:
        return True

    organization_id = get_yc_config_value(args, "organization-id")
    if organization_id:
        args.organization_id = organization_id
        vprint(f"Организация выбрана автоматически из yc config: {organization_id}.")
        return True

    organizations = find_organizations(args)
    if len(organizations) == 1:
        args.organization_id = organizations[0]["id"]
        organization_name = organizations[0]["name"] or "<без имени>"
        vprint(f"Организация выбрана автоматически: {organization_name} ({args.organization_id}).")
        return True

    if len(organizations) > 1:
        print_organization_candidates(organizations)
        die("Укажите нужную организацию через --organization-id или сохраните ее в выбранном аккаунте.")

    return False


def auto_select_target(args: argparse.Namespace) -> None:
    if args.folder_id:
        vprint(f"Режим выбран автоматически: использую папку {args.folder_id}.")
        return

    if args.create_cloud:
        args.yc_bin = resolve_yc(args.yc_bin)
        if not auto_select_billing_account(args):
            die("Для создания облака нужен платежный аккаунт. Добавьте его в аккаунт через --add-account или передайте --billing-account-id.")
        if not auto_select_organization(args):
            die("Для создания облака нужна организация. Добавьте ее в аккаунт через --add-account или передайте --organization-id.")
        vprint("Режим выбран: будет создано новое облако и папка.")
        return

    args.yc_bin = resolve_yc(args.yc_bin)

    if auto_select_billing_account(args):
        if not auto_select_organization(args):
            die("Для создания облака нужна организация. Добавьте ее в аккаунт через --add-account или передайте --organization-id.")
        args.create_cloud = True
        folder_name = args.folder_name or DEFAULT_FOLDER_NAME
        vprint(f"Папка не задана, поэтому будет создано новое облако и папка `{folder_name}` внутри него.")
        return

    folder_id = get_yc_config_value(args, "folder-id")
    if folder_id:
        args.folder_id = folder_id
        vprint(f"Режим выбран автоматически: folder-id взят из yc config: {folder_id}.")
        return

    die(
        "Не удалось автоматически определить папку или данные для создания облака. "
        "Передайте --folder-id либо сохраните billing/organization в аккаунте."
    )


def require_id(obj: Any, what: str) -> str:
    if isinstance(obj, dict) and isinstance(obj.get("id"), str) and obj["id"]:
        return obj["id"]
    raise CliError(f"Не удалось прочитать id {what} из JSON-ответа yc: {json.dumps(obj, ensure_ascii=False)[:500]}")


def find_ipv4(obj: Any) -> str | None:
    if isinstance(obj, dict):
        external = obj.get("external_ipv4_address")
        if isinstance(external, dict):
            value = external.get("address")
            if is_ipv4(value):
                return value

        for key in ("address", "ip_address", "external_ip_address"):
            value = obj.get(key)
            if is_ipv4(value):
                return value

        for value in obj.values():
            found = find_ipv4(value)
            if found:
                return found

    if isinstance(obj, list):
        for value in obj:
            found = find_ipv4(value)
            if found:
                return found

    if isinstance(obj, str):
        for match in IPV4_RE.findall(obj):
            if is_ipv4(match):
                return match

    return None


def is_ipv4(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        ipaddress.IPv4Address(value)
        return True
    except ipaddress.AddressValueError:
        return False


def in_allowed_ranges(ip: str, networks: list[ipaddress.IPv4Network]) -> bool:
    address = ipaddress.IPv4Address(ip)
    return any(address in network for network in networks)


def safe_name(prefix: str) -> str:
    cleaned = re.sub(r"[^a-z0-9-]+", "-", prefix.lower()).strip("-")
    if not cleaned or not cleaned[0].isalpha():
        cleaned = f"yc-{cleaned}"
    cleaned = cleaned[:40].strip("-")
    suffix = f"{int(time.time())}-{secrets.token_hex(3)}"
    name = f"{cleaned}-{suffix}"[:63].strip("-")
    if len(name) < 3:
        name = f"yc-{secrets.token_hex(4)}"
    return name


def create_cloud(args: argparse.Namespace, state: CreatedState) -> str:
    cloud_name = args.cloud_name or state.cloud_name or default_cloud_name()
    state.cloud_name = cloud_name
    cmd = [
        "resource-manager",
        "cloud",
        "create",
        cloud_name,
        "--billing-account-id",
        args.billing_account_id,
        "--format",
        "json",
    ]
    if args.organization_id:
        cmd.extend(["--organization-id", args.organization_id])
    if args.labels:
        cmd.extend(["--labels", args.labels])

    data = run_yc(args.yc_bin, cmd, profile=args.profile, token=args.yc_token, timeout=args.timeout)
    cloud_id = require_id(data, "облака")
    state.cloud_id = cloud_id
    state.cloud_name = cloud_name
    print(f"\nОблако {cloud_name} создано:")
    return cloud_id


def create_folder(args: argparse.Namespace, cloud_id: str, state: CreatedState) -> str:
    folder_name = args.folder_name or DEFAULT_FOLDER_NAME
    cmd = [
        "resource-manager",
        "folder",
        "create",
        folder_name,
        "--cloud-id",
        cloud_id,
        "--format",
        "json",
    ]
    if args.labels:
        cmd.extend(["--labels", args.labels])

    data = run_yc(args.yc_bin, cmd, profile=args.profile, token=args.yc_token, timeout=args.timeout)
    folder_id = require_id(data, "папки")
    state.folder_id = folder_id
    state.folder_name = folder_name
    vprint(f"Создана папка: {folder_name} ({folder_id})")
    return folder_id


def create_address(args: argparse.Namespace, folder_id: str, attempt: int) -> tuple[str, str, str]:
    address_name = safe_name(f"{args.name_prefix}-addr-{attempt}")
    cmd = [
        "vpc",
        "address",
        "create",
        "--name",
        address_name,
        "--folder-id",
        folder_id,
        "--external-ipv4",
        f"zone={args.zone}",
        "--format",
        "json",
    ]
    if args.labels:
        cmd.extend(["--labels", args.labels])

    data = run_yc(args.yc_bin, cmd, profile=args.profile, token=args.yc_token, timeout=args.timeout)
    address_id = require_id(data, "адреса")
    ip = find_ipv4(data)
    if not ip:
        raise CliError(f"Адрес создан, но IPv4 не найден в JSON-ответе yc: {json.dumps(data, ensure_ascii=False)[:500]}")
    return address_id, address_name, ip


def delete_address(args: argparse.Namespace, folder_id: str, address_id: str) -> None:
    try:
        run_yc(
            args.yc_bin,
            [
                "vpc",
                "address",
                "delete",
                "--id",
                address_id,
                "--folder-id",
                folder_id,
                "--format",
                "json",
            ],
            profile=args.profile,
            token=args.yc_token,
            timeout=args.timeout,
            expect_json=False,
            confirm_delete=True,
        )
    except CliError as exc:
        message = str(exc).lower()
        if is_not_found_or_deleting(message):
            vprint(f"Адрес {address_id} уже отсутствует. Считаю удаление завершенным.")
            return
        raise


def delete_cloud(args: argparse.Namespace, state: CreatedState, cloud_id: str) -> None:
    if not state.cloud_id or cloud_id != state.cloud_id:
        raise CliError("Отказываюсь удалять облако: оно не было создано этим запуском скрипта.")

    cmd = [
        "resource-manager",
        "cloud",
        "delete",
        "--id",
        cloud_id,
        "--delete-after",
        args.delete_after,
        "--format",
        "json",
    ]
    run_yc(
        args.yc_bin,
        cmd,
        profile=args.profile,
        token=args.yc_token,
        timeout=args.timeout,
        expect_json=False,
        confirm_delete=True,
    )


def schedule_cloud_deletion(args: argparse.Namespace, cloud_id: str, cloud_name: str | None = None) -> None:
    state = CreatedState(cloud_id=cloud_id, cloud_name=cloud_name)
    delete_cloud(args, state, cloud_id)
    print(f"Облако {resource_name(cloud_name, cloud_id)} удалено")


def create_cloud_with_quota_retry(
    args: argparse.Namespace,
    state: CreatedState,
    conn: sqlite3.Connection,
) -> str:
    while True:
        try:
            return create_cloud(args, state)
        except CliError as exc:
            if not is_cloud_quota_error(str(exc)):
                raise

            cleanup_old_clouds(conn, args, current_cloud_id=state.cloud_id)
            if args.quota_retry_delay > 0:
                print(f"Лимит облаков. Жду {args.quota_retry_delay} сек. и пробую снова.")
                time.sleep(args.quota_retry_delay)
            else:
                print("Лимит облаков. Пробую снова.")


def state_to_console_dict(state: CreatedState) -> dict[str, Any]:
    return {
        "созданное_облако": {
            "id": state.cloud_id,
            "имя": state.cloud_name,
        },
        "папка": {
            "id": state.folder_id,
            "имя": state.folder_name,
        },
        "сохраненный_адрес": {
            "id": state.kept_address_id,
            "имя": state.kept_address_name,
            "ip": state.kept_ip,
        },
        "незавершенная_попытка": {
            "номер": state.pending_attempt,
            "id": state.pending_address_id,
            "имя": state.pending_address_name,
            "ip": state.pending_ip,
        },
        "завершенных_попыток": state.attempts_completed,
        "удаленные_адреса": state.deleted_address_ids,
    }


def print_dry_run(args: argparse.Namespace) -> None:
    print("Пробный запуск: ресурсы не будут созданы или удалены.")
    print(f"Аккаунт: {getattr(args, 'selected_account_name', '<не выбран>')}")
    print(f"Разрешенные CIDR: {', '.join(args.cidr)}")
    print(f"Максимум попыток: {args.max_attempts}")
    print(f"Зона: {args.zone}")
    print(f"SQLite прогресс: {args.db_file}")
    print(f"Пауза после неудачного цикла: {args.retry_delay} сек.")
    print(f"YC token: {'загружен' if args.yc_token else 'не задан; будет использован профиль/конфиг yc'}")
    if args.create_cloud:
        print(f"Организация: {args.organization_id}")
        print(f"Платежный аккаунт: {args.billing_account_id}")
        print("Будет создано новое облако.")
        print(f"После создания облака скрипт сразу создаст папку `{args.folder_name or DEFAULT_FOLDER_NAME}`.")
        print("Первый подходящий адрес будет сохранен, после этого скрипт остановит текущую попытку.")
        print("Неподходящие адреса, созданные этим запуском, будут удалены.")
        if args.delete_created_cloud_on_miss:
            print(f"Если подходящий адрес не найдется, созданное облако будет запланировано на удаление через {args.delete_after}.")
        else:
            print("Если подходящий адрес не найдется, созданное облако останется в аккаунте.")
    else:
        print(f"Будет использована существующая папка: {args.folder_id}")
        print("Первый подходящий адрес будет сохранен, после этого скрипт остановит текущую попытку.")
        print("Неподходящие адреса, созданные этим запуском, будут удалены.")


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = RussianArgumentParser(
        add_help=False,
        description="Резервирует внешний IPv4-адрес Yandex Cloud и оставляет его только если он входит в разрешенные CIDR.",
    )
    parser._optionals.title = "параметры"
    parser.add_argument("-h", "--help", action="help", help="показать эту справку и выйти")

    target = parser.add_mutually_exclusive_group()
    target.add_argument("--folder-id", help="ID существующей папки, в которой нужно создавать адреса. Если не задан, скрипт попробует определить папку автоматически.")
    target.add_argument("--create-cloud", action="store_true", help=f"Создать новое облако, затем сразу создать в нем папку. Имя папки по умолчанию: {DEFAULT_FOLDER_NAME}.")

    parser.add_argument("--organization-id", help="ID организации для режима --create-cloud.")
    parser.add_argument("--billing-account-id", help="ID платежного аккаунта для режима --create-cloud.")
    parser.add_argument("--cloud-name", help="Имя облака для режима --create-cloud. По умолчанию: yc-YYYYMMDDHHMMSS.")
    parser.add_argument("--folder-name", help=f"Имя папки для режима --create-cloud. По умолчанию: {DEFAULT_FOLDER_NAME}.")
    parser.add_argument("--delete-created-cloud-on-miss", action="store_true", default=True, help="Если подходящий адрес не найден, запланировать удаление облака, созданного этим запуском. Включено по умолчанию.")
    parser.add_argument("--keep-created-cloud-on-miss", dest="delete_created_cloud_on_miss", action="store_false", help="Не удалять созданное облако, если подходящий адрес не найден.")
    parser.add_argument("--delete-after", default=DEFAULT_DELETE_AFTER, help=f"Задержка для команды yc resource-manager cloud delete. По умолчанию: {DEFAULT_DELETE_AFTER}.")

    parser.add_argument("--cidr", action="append", default=list(DEFAULT_CIDRS), help="Разрешенный CIDR. Можно указать несколько раз. По умолчанию используются заданные в скрипте диапазоны.")
    parser.add_argument("--zone", default=DEFAULT_ZONE, help=f"Зона внешнего IPv4-адреса. По умолчанию: {DEFAULT_ZONE}.")
    parser.add_argument("--max-attempts", type=int, default=ATTEMPTS_PER_CLOUD, help=f"Максимум попыток создать/удалить адрес в одном облаке. Жесткий лимит: {MAX_ATTEMPTS_CAP}.")
    parser.add_argument("--name-prefix", default="yc-ip-picker", help="Префикс имен создаваемых ресурсов.")
    parser.add_argument("--labels", default="managed-by=yc-ip-picker", help="Метки для создаваемых ресурсов. Передайте пустую строку, чтобы отключить метки.")

    parser.add_argument("--yc-bin", default="yc", help="Путь или имя исполняемого файла yc CLI.")
    parser.add_argument("--profile", help="Профиль yc CLI.")
    parser.add_argument("--db-file", default=str(DEFAULT_DB_FILE), help="Путь к SQLite-файлу прогресса.")
    parser.add_argument("--account", help="Название или номер сохраненного аккаунта.")
    parser.add_argument("--add-account", action="store_true", help="Добавить новый аккаунт в локальную базу.")
    parser.add_argument("--list-accounts", action="store_true", help="Показать сохраненные аккаунты и выйти.")
    parser.add_argument("--reset-progress", action="store_true", help="Сбросить незавершенный прогресс и начать новый запуск.")
    parser.add_argument("--retry-delay", type=int, default=DEFAULT_RETRY_DELAY_SECONDS, help="Пауза в секундах перед созданием следующего облака после неудачного цикла. По умолчанию: 0.")
    parser.add_argument("--quota-retry-delay", type=int, default=DEFAULT_QUOTA_RETRY_DELAY_SECONDS, help=f"Пауза в секундах, если Yandex Cloud временно не дает создать ресурс из-за квоты или лимита скорости. По умолчанию: {DEFAULT_QUOTA_RETRY_DELAY_SECONDS}.")
    parser.add_argument("--timeout", type=int, default=180, help="Таймаут одной команды yc в секундах.")
    parser.add_argument("--verbose", action="store_true", help="Показывать технические детали: команды yc, SQLite и автоопределение параметров.")
    parser.add_argument("--dry-run", action="store_true", help="Показать план и выйти без изменения облачных ресурсов.")
    return parser.parse_args(argv)


def validate_args(args: argparse.Namespace) -> list[ipaddress.IPv4Network]:
    if args.max_attempts < 1:
        die("--max-attempts должен быть не меньше 1")
    if args.max_attempts > MAX_ATTEMPTS_CAP:
        die(f"--max-attempts ограничен значением {MAX_ATTEMPTS_CAP}")
    if args.retry_delay < 0:
        die("--retry-delay должен быть не меньше 0")
    if args.quota_retry_delay < 0:
        die("--quota-retry-delay должен быть не меньше 0")

    if args.folder_id and args.create_cloud:
        die("Нельзя одновременно использовать существующую папку и режим создания нового облака")
    if not args.folder_id and not args.create_cloud:
        die("Не выбрана папка и не включено создание нового облака")

    if args.create_cloud:
        if not args.billing_account_id:
            die("--billing-account-id обязателен при использовании --create-cloud")
        if not args.organization_id:
            die("--organization-id обязателен при использовании --create-cloud")
    networks: list[ipaddress.IPv4Network] = []
    for value in args.cidr:
        try:
            network = ipaddress.IPv4Network(value, strict=False)
        except ValueError as exc:
            die(f"Некорректный CIDR `{value}`: {exc}")
        if network.version != 4:
            die(f"Поддерживаются только IPv4 CIDR: {value}")
        networks.append(network)

    if args.labels == "":
        args.labels = None

    return networks


def clear_pending_address(state: CreatedState) -> None:
    state.pending_address_id = None
    state.pending_address_name = None
    state.pending_ip = None
    state.pending_attempt = None


def finish_pending_address(
    args: argparse.Namespace,
    state: CreatedState,
    networks: list[ipaddress.IPv4Network],
    conn: sqlite3.Connection,
    run_id: int,
    folder_id: str,
) -> bool:
    if not state.pending_address_id or not state.pending_ip:
        return False

    attempt = state.pending_attempt or state.attempts_completed + 1
    vprint(f"\nПродолжаю незавершенную попытку {attempt}: {state.pending_ip} ({state.pending_address_id})")
    print(f"{attempt}. {state.pending_ip}")

    if in_allowed_ranges(state.pending_ip, networks):
        state.kept_address_id = state.pending_address_id
        state.kept_address_name = state.pending_address_name
        state.kept_ip = state.pending_ip
        state.attempts_completed = max(state.attempts_completed, attempt)
        clear_pending_address(state)
        save_progress(conn, run_id, state)
        print(f"Подходящий IP найден: {state.kept_ip}")
        return True

    vprint(f"{state.pending_ip} не входит в разрешенные CIDR. Удаляю адрес {state.pending_address_id}.")
    address_id = state.pending_address_id
    delete_address(args, folder_id, address_id)
    if address_id not in state.deleted_address_ids:
        state.deleted_address_ids.append(address_id)
    state.attempts_completed = max(state.attempts_completed, attempt)
    clear_pending_address(state)
    save_progress(conn, run_id, state)
    return False


def main(argv: list[str]) -> int:
    global VERBOSE
    args = parse_args(argv)
    VERBOSE = bool(args.verbose)
    db_path = Path(args.db_file)
    conn = connect_progress_db(db_path)
    vprint(f"SQLite прогресс: {db_path}")

    if args.add_account:
        prompt_and_create_account(conn)
        return 0

    if args.list_accounts:
        print_accounts(load_accounts(conn))
        return 0

    if args.reset_progress:
        reset_running_progress(conn)

    active_progress = load_active_progress(conn)
    account = resolve_runtime_account(conn, args, active_progress)
    apply_account_to_args(args, account)
    args.yc_bin = resolve_yc(args.yc_bin)

    if args.dry_run:
        auto_select_target(args)
        validate_args(args)
        print_dry_run(args)
        return 0

    state: CreatedState
    run_id: int

    if active_progress:
        run_id = int(active_progress["id"])
        state = state_from_progress_row(active_progress)
        apply_progress_to_args(active_progress, args)
        vprint(f"Найден незавершенный запуск #{run_id}. Продолжаю с сохраненного места.")
        if VERBOSE:
            print(json.dumps(state_to_console_dict(state), ensure_ascii=False, indent=2))
        networks = validate_args(args)
    else:
        auto_select_target(args)
        networks = validate_args(args)
        state = CreatedState()
        if not args.create_cloud:
            state.folder_id = args.folder_id
        run_id = create_progress_run(conn, args, state)

    if args.create_cloud and args.delete_created_cloud_on_miss:
        cleanup_old_clouds(conn, args, current_cloud_id=state.cloud_id)

    try:
        if args.create_cloud:
            if state.cloud_id:
                cloud_id = state.cloud_id
                vprint(f"Использую сохраненное облако: {state.cloud_name or '<без имени>'} ({cloud_id})")
                print(f"\nОблако {resource_name(state.cloud_name, cloud_id)}:")
            else:
                cloud_id = create_cloud_with_quota_retry(args, state, conn)
                save_progress(conn, run_id, state)

            if state.folder_id:
                folder_id = state.folder_id
                vprint(f"Использую сохраненную папку: {state.folder_name or '<без имени>'} ({folder_id})")
            else:
                folder_id = create_folder(args, cloud_id, state)
                save_progress(conn, run_id, state)
        else:
            folder_id = state.folder_id or args.folder_id
            state.folder_id = folder_id
            save_progress(conn, run_id, state)

        assert folder_id is not None

        if finish_pending_address(args, state, networks, conn, run_id, folder_id):
            save_progress(conn, run_id, state, status="completed")

        for attempt in range(state.attempts_completed + 1, args.max_attempts + 1):
            if state.kept_ip:
                break

            address_id, address_name, ip = create_address(args, folder_id, attempt)
            state.pending_address_id = address_id
            state.pending_address_name = address_name
            state.pending_ip = ip
            state.pending_attempt = attempt
            save_progress(conn, run_id, state)
            print(f"{attempt}. {ip}")

            if in_allowed_ranges(ip, networks):
                state.kept_address_id = address_id
                state.kept_address_name = address_name
                state.kept_ip = ip
                state.attempts_completed = attempt
                clear_pending_address(state)
                save_progress(conn, run_id, state, status="completed")
                print(f"Подходящий IP найден: {ip}")
                break

            vprint(f"{ip} не входит в разрешенные CIDR. Удаляю адрес {address_id}.")
            delete_address(args, folder_id, address_id)
            state.deleted_address_ids.append(address_id)
            state.attempts_completed = attempt
            clear_pending_address(state)
            save_progress(conn, run_id, state)

        if not state.kept_ip:
            vprint("\nПодходящий IP не найден за заданное число попыток.")
            save_progress(conn, run_id, state, status="no_match")
            if args.create_cloud and args.delete_created_cloud_on_miss and state.cloud_id:
                vprint(f"Планирую удаление созданного облака через {args.delete_after}: {state.cloud_id}")
                try:
                    schedule_cloud_deletion(args, state.cloud_id, state.cloud_name)
                    mark_cloud_delete_requested(conn, run_id)
                except CliError as exc:
                    message = str(exc)
                    if is_not_found_or_deleting(message):
                        mark_cloud_delete_requested(conn, run_id, message)
                        print(f"Облако {resource_name(state.cloud_name, state.cloud_id)} удалено")
                    else:
                        mark_cloud_delete_error(conn, run_id, message)
                        print(f"Облако {resource_name(state.cloud_name, state.cloud_id)} пока не удалилось. Попробую позже.")
                        vprint(f"Причина: {message}")

        if VERBOSE:
            print("\nИтог:")
            print(json.dumps(state_to_console_dict(state), ensure_ascii=False, indent=2))
        if state.kept_ip and args.create_cloud:
            print(f"Облако {resource_name(state.cloud_name, state.cloud_id)} оставлено")
        return 0 if state.kept_ip else 1

    except CliError as exc:
        error = str(exc)
        if is_saved_resource_missing_error(error, state):
            abandon_progress(conn, run_id, error)
            print("\nСохраненное облако или папка уже удалены. Начинаю новый цикл.")
            return 1

        if is_transient_yc_error(error):
            save_progress(conn, run_id, state, last_error=error)
            delay = args.quota_retry_delay
            if delay > 0:
                print(f"\nВременная ошибка Yandex Cloud. Жду {delay} сек. и продолжаю.")
                try:
                    time.sleep(delay)
                except KeyboardInterrupt:
                    print("\nОстановлено пользователем.")
                    return 2
            else:
                print("\nВременная ошибка Yandex Cloud. Продолжаю.")
            return 1

        save_progress(conn, run_id, state, last_error=error)
        if VERBOSE:
            print(f"\nОШИБКА: {exc}", file=sys.stderr)
        else:
            print(f"\nОШИБКА: {concise_error(error)}", file=sys.stderr)
        if VERBOSE:
            print("\nПромежуточное состояние:", file=sys.stderr)
            print(json.dumps(state_to_console_dict(state), ensure_ascii=False, indent=2), file=sys.stderr)
        return 2


def run_forever(argv: list[str]) -> int:
    while True:
        exit_code = main(argv)
        if exit_code == 2:
            print("\nСкрипт остановлен из-за ошибки. Исправьте настройки и запустите снова.")
            return exit_code

        args = parse_args(argv)
        if exit_code == 0:
            vprint("\nПодходящий IP найден. Сразу создаю следующее облако.")
            continue

        if exit_code == 1:
            if args.retry_delay > 0:
                vprint(
                    f"\nПодходящий IP в текущем облаке не найден. "
                    f"Следующее облако будет создано через {args.retry_delay} сек."
                )
                try:
                    time.sleep(args.retry_delay)
                except KeyboardInterrupt:
                    print("\nОстановлено пользователем.")
                    return exit_code
            else:
                vprint("\nПодходящий IP в текущем облаке не найден. Сразу создаю следующее облако.")
            continue

        vprint(
            f"\nСкрипт завершил текущий цикл с кодом {exit_code}. "
            f"Следующий запуск через {RESTART_DELAY_SECONDS // 60} минут."
        )
        try:
            time.sleep(RESTART_DELAY_SECONDS)
        except KeyboardInterrupt:
            print("\nОстановлено пользователем.")
            return exit_code


if __name__ == "__main__":
    single_run_flags = {"--dry-run", "--add-account", "--list-accounts"}
    if any(flag in sys.argv[1:] for flag in single_run_flags):
        raise SystemExit(main(sys.argv[1:]))
    raise SystemExit(run_forever(sys.argv[1:]))
