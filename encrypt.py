#!/usr/bin/env python3
"""Encrypt a file using HaGemi-AES with a 0600-permission password file."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from hagemi_aes import (
    STANDARD_SPELL,
    encrypt_bytes,
    load_password_file,
    load_spell_file,
)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Encrypt a file with HaGemi-AES (NIST AES-128 VM).",
    )
    parser.add_argument(
        "password_file",
        help="Path to password file (must have 0600 permissions).",
    )
    parser.add_argument(
        "input_file",
        help="Path to the plaintext file to encrypt.",
    )
    parser.add_argument(
        "-o",
        "--output",
        help="Output ciphertext file path (default: <input_file>.haes; use '-' for stdout).",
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
        plaintext = in_path.read_bytes()
        cipher_text = encrypt_bytes(plaintext, password, spell=spell)

        if args.output == "-":
            sys.stdout.write(cipher_text + "\n")
            return 0

        out_path = Path(args.output) if args.output else Path(f"{in_path}.haes")
        if out_path.exists() and not args.force:
            raise FileExistsError(
                f"Output file already exists: {out_path} (use -f/--force to overwrite or -o to choose another path)"
            )

        out_path.write_text(cipher_text + "\n", encoding="utf-8")
        print(f"Encrypted '{in_path}' -> '{out_path}'")
        return 0
    except (FileNotFoundError, PermissionError, FileExistsError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
