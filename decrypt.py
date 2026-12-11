#!/usr/bin/env python3
"""Decrypt a HaGemi-AES encrypted file using a 0600-permission password file."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from hagemi_aes import (
    STANDARD_SPELL,
    decrypt_bytes,
    load_password_file,
    load_spell_file,
)


def default_output_path(in_path: Path) -> Path:
    text = str(in_path)
    if text.endswith(".haes") and len(text) > len(".haes"):
        return Path(text[: -len(".haes")])
    return Path(f"{text}.dec")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Decrypt a HaGemi-AES (.haes) file (NIST AES-128 VM).",
    )
    parser.add_argument(
        "password_file",
        help="Path to password file (must have 0600 permissions).",
    )
    parser.add_argument(
        "input_file",
        help="Path to the encrypted (.haes) file to decrypt.",
    )
    parser.add_argument(
        "-o",
        "--output",
        help="Output plaintext file path (default: strip '.haes' or append '.dec'; use '-' for stdout).",
    )
    parser.add_argument(
        "-f",
        "--force",
        action="store_true",
        help="Overwrite output file if it already exists.",
    )
    parser.add_argument(
        "--spell",
        help="Optional path to a custom HaGemi-AES spell file (defaults to standard AES-128).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        password = load_password_file(args.password_file)

        in_path = Path(args.input_file)
        if not in_path.exists():
            raise FileNotFoundError(f"Input file not found: {in_path}")
        if not in_path.is_file():
            raise ValueError(f"Input path is not a regular file: {in_path}")

        spell = load_spell_file(args.spell) if args.spell else STANDARD_SPELL
        cipher_text = in_path.read_text(encoding="utf-8")
        plaintext = decrypt_bytes(cipher_text, password, spell=spell)

        if args.output == "-":
            sys.stdout.buffer.write(plaintext)
            return 0

        out_path = Path(args.output) if args.output else default_output_path(in_path)
        if out_path.exists() and not args.force:
            raise FileExistsError(
                f"Output file already exists: {out_path} (use -f/--force to overwrite or -o to choose another path)"
            )

        out_path.write_bytes(plaintext)
        print(f"Decrypted '{in_path}' -> '{out_path}'")
        return 0
    except (FileNotFoundError, PermissionError, FileExistsError, ValueError, UnicodeDecodeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
