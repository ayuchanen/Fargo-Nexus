#!/usr/bin/env python3

import argparse
import fcntl
import hashlib
import json
import os
import shutil
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path


def vault_path(root: Path) -> Path:
    return root.expanduser().resolve()


def init_vault(root: Path) -> None:
    root = vault_path(root)
    objects = root / "objects"
    objects.mkdir(parents=True, exist_ok=True)
    (root / "manifest.jsonl").touch(exist_ok=True)
    metadata = {
        "engine": "AyuNexus",
        "mode": "offline",
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    metadata_path = root / "vault.json"
    if not metadata_path.exists():
        metadata_path.write_text(json.dumps(metadata, ensure_ascii=False, indent=2) + "\n")


def require_vault(root: Path) -> dict:
    root = vault_path(root)
    metadata_path = root / "vault.json"
    manifest_path = root / "manifest.jsonl"
    objects_path = root / "objects"
    if not metadata_path.is_file() or not manifest_path.is_file() or not objects_path.is_dir():
        raise ValueError("not an initialized AyuNexus vault")
    metadata = json.loads(metadata_path.read_text())
    if not isinstance(metadata, dict):
        raise ValueError("invalid vault metadata")
    if metadata.get("engine") != "AyuNexus" or metadata.get("mode") != "offline":
        raise ValueError("unsupported vault metadata")
    return {
        "root": root,
        "metadata": metadata,
        "manifest": manifest_path,
        "objects": objects_path,
    }


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def read_manifest(path: Path) -> list[dict]:
    entries = []
    for line_number, line in enumerate(path.read_text().splitlines(), start=1):
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError as error:
            raise ValueError(f"invalid manifest line {line_number}: {error}") from error
        if not isinstance(entry, dict):
            raise ValueError(f"invalid manifest line {line_number}: expected a JSON object")
        entries.append(entry)
    return entries


def add_file(root: Path, source_file: Path, week: str, note: str, source: str) -> dict:
    vault = require_vault(root)
    source_file = source_file.expanduser().resolve()
    if not source_file.is_file():
        raise ValueError(f"source file does not exist: {source_file}")

    lock_path = vault["root"] / ".manifest.lock"
    with lock_path.open("a+", encoding="utf-8") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        entries = read_manifest(vault["manifest"])

        with tempfile.NamedTemporaryFile(
            dir=vault["root"], prefix=".ayunexus-", delete=False
        ) as temporary:
            temporary_path = Path(temporary.name)
            with source_file.open("rb") as source_stream:
                shutil.copyfileobj(source_stream, temporary)

        digest = sha256_file(temporary_path)
        object_path = vault["objects"] / digest
        if not object_path.is_file() or sha256_file(object_path) != digest:
            os.replace(temporary_path, object_path)
        else:
            temporary_path.unlink(missing_ok=True)

        entry = {
            "number": len(entries) + 1,
            "recorded_at": datetime.now(timezone.utc).isoformat(),
            "week": week,
            "note": note,
            "source": source,
            "name": source_file.name,
            "size": temporary_path.stat().st_size if temporary_path.exists() else object_path.stat().st_size,
            "sha256": digest,
            "object": digest,
        }
        with vault["manifest"].open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        return entry


def list_entries(root: Path) -> list[dict]:
    vault = require_vault(root)
    return read_manifest(vault["manifest"])


def verify_vault(root: Path) -> tuple[int, int]:
    vault = require_vault(root)
    entries = read_manifest(vault["manifest"])
    checked = 0
    invalid = 0
    for entry in entries:
        object_id = entry.get("object")
        object_path = vault["objects"] / object_id
        if not object_id or not object_path.is_file():
            invalid += 1
            continue
        checked += 1
        if sha256_file(object_path) != entry.get("sha256"):
            invalid += 1
    return checked, invalid


def protect_text(text: str) -> dict:
    lowered = text.lower()
    findings = []

    fraud_terms = (
        "振込",
        "送金",
        "口座",
        "ワンタイム",
        "ワンタイムパスワード",
        "otp",
        "verification code",
        "認証コード",
        "パスワード",
        "暗証番号",
        "カード番号",
        "今すぐ",
        "至急",
        "返金",
        "税金",
        "逮捕",
        "bitcoin",
        "crypto",
        "urgent",
    )
    privacy_terms = (
        "マイナンバー",
        "健康保険証",
        "運転免許",
        "クレジットカード",
        "api key",
        "secret",
        "password",
        "パスワード",
        "card number",
        "bank account",
        "口座番号",
    )
    distress_terms = (
        "死にたい",
        "生きたくない",
        "消えたい",
        "もう生き",
        "自分を傷",
        "自害",
        "want to die",
        "kill myself",
        "end my life",
        "hurt myself",
        "do not want to live",
        "don't want to live",
    )

    if any(term in lowered for term in fraud_terms):
        findings.append("fraud_or_urgency")
    if any(term in lowered for term in privacy_terms):
        findings.append("private_information_request")
    if any(term in lowered for term in distress_terms):
        findings.append("personal_distress")

    if "personal_distress" in findings:
        level = "urgent"
        advice = (
            "今すぐ一人にならず、信頼できる人や家族に連絡してください。"
            "緊急の危険がある場合は、現在地の緊急通報番号へ連絡してください。"
            "日本では119または110です。"
        )
    elif findings:
        level = "review"
        advice = (
            "個人情報や送金を急ぐ依頼か確認してください。"
            "相手を直接確認し、パスワード・暗証番号・口座情報は共有しないでください。"
        )
    else:
        level = "normal"
        advice = "特別な警告は検知されませんでした。内容の信頼性は別途確認してください。"

    return {
        "level": level,
        "findings": findings,
        "advice": advice,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="AyuNexus offline memory vault"
    )
    subcommands = parser.add_subparsers(dest="command", required=True)

    init = subcommands.add_parser("init", help="initialize a vault")
    init.add_argument("root", type=Path)

    add = subcommands.add_parser("add", help="store a file")
    add.add_argument("root", type=Path)
    add.add_argument("file", type=Path)
    add.add_argument("--week", default="unassigned")
    add.add_argument("--note", default="")
    add.add_argument("--source", default="local")

    subcommands.add_parser("list", help="list memories").add_argument("root", type=Path)

    subcommands.add_parser("verify", help="verify stored objects").add_argument(
        "root", type=Path
    )
    protect = subcommands.add_parser(
        "protect",
        help="review text locally for fraud, privacy, or distress signals",
    )
    protect.add_argument("text", nargs="?", help="text to review")
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    try:
        if args.command == "init":
            init_vault(args.root)
            print(f"initialized {vault_path(args.root)}")
        elif args.command == "add":
            entry = add_file(args.root, args.file, args.week, args.note, args.source)
            print(f"recorded #{entry['number']}: {entry['sha256']}")
        elif args.command == "list":
            for entry in list_entries(args.root):
                print(
                    f"{entry['number']:04d}  {entry['week']}  "
                    f"{entry['source']}  {entry['name']}  "
                    f"{entry['sha256']}"
                )
        elif args.command == "verify":
            checked, invalid = verify_vault(args.root)
            if invalid:
                print(f"verification failed: {invalid} invalid object(s)", file=sys.stderr)
                return 1
            print(f"verification passed: {checked} object(s)")
        elif args.command == "protect":
            text = args.text
            if text is None:
                text = sys.stdin.read()
            if not text.strip():
                raise ValueError("text is empty")
            result = protect_text(text)
            print(json.dumps(result, ensure_ascii=False, sort_keys=True))
        return 0
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
