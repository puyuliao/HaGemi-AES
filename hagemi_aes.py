"""HaGemi-AES (H-AES): NIST FIPS-197 AES-128 VM using 哈基米 opcodes."""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import stat
from pathlib import Path

# --- 1. GF(2^8) Finite Field Arithmetic & Dynamic S-Box ---


def gf_mul(a: int, b: int) -> int:
    """Multiply two bytes in GF(2^8) modulo x^8 + x^4 + x^3 + x + 1 (0x11B)."""
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


def gf_inv(a: int) -> int:
    """Multiplicative inverse in GF(2^8) via Fermat's Little Theorem (a^254)."""
    if a == 0:
        return 0
    res, base, exp = 1, a, 254
    while exp:
        if exp & 1:
            res = gf_mul(res, base)
        base = gf_mul(base, base)
        exp >>= 1
    return res


def rotl8(x: int, shift: int) -> int:
    """Rotate an 8-bit integer left by `shift` bits."""
    return ((x << shift) | (x >> (8 - shift))) & 0xFF


SBOX: list[int] = [
    (b := gf_inv(i)) ^ rotl8(b, 1) ^ rotl8(b, 2) ^ rotl8(b, 3) ^ rotl8(b, 4) ^ 0x63
    for i in range(256)
]
INV_SBOX: list[int] = [0] * 256
for _i, _v in enumerate(SBOX):
    INV_SBOX[_v] = _i


# --- 2. Core AES-128 State Operations (4x4 Column-Major State) ---


def sub_bytes(state: list[int], inv: bool = False) -> list[int]:
    box = INV_SBOX if inv else SBOX
    return [box[b] for b in state]


def shift_rows(state: list[int], inv: bool = False) -> list[int]:
    out = [0] * 16
    for r in range(4):
        for c in range(4):
            src_c = (c - r) % 4 if inv else (c + r) % 4
            out[c * 4 + r] = state[src_c * 4 + r]
    return out


def mix_columns(state: list[int], inv: bool = False) -> list[int]:
    out = [0] * 16
    m = [0x0E, 0x0B, 0x0D, 0x09] if inv else [0x02, 0x03, 0x01, 0x01]
    for c in range(4):
        col = state[c * 4 : c * 4 + 4]
        for r in range(4):
            out[c * 4 + r] = (
                gf_mul(col[0], m[(0 - r) % 4])
                ^ gf_mul(col[1], m[(1 - r) % 4])
                ^ gf_mul(col[2], m[(2 - r) % 4])
                ^ gf_mul(col[3], m[(3 - r) % 4])
            )
    return out


def add_round_key(state: list[int], round_key: list[int]) -> list[int]:
    return [a ^ b for a, b in zip(state, round_key)]


# --- 3. NIST FIPS-197 AES-128 Key Schedule ---


def expand_key(key: bytes, num_keys: int) -> list[list[int]]:
    """Expand a 16-byte AES-128 key into `num_keys` 16-byte round keys."""
    if len(key) != 16:
        raise ValueError(f"AES-128 key must be 16 bytes, got {len(key)}")
    if num_keys < 0:
        raise ValueError(f"num_keys must be non-negative, got {num_keys}")
    if num_keys == 0:
        return []

    w = [list(key[i : i + 4]) for i in range(0, 16, 4)]
    rcon = 1
    while len(w) < num_keys * 4:
        temp = w[-1][:]
        if len(w) % 4 == 0:
            temp = [SBOX[b] for b in temp[1:] + temp[:1]]
            temp[0] ^= rcon
            rcon = gf_mul(rcon, 2)
        w.append([a ^ b for a, b in zip(w[-4], temp)])
    return [sum(w[i * 4 : (i + 1) * 4], []) for i in range(num_keys)]


# --- 4. HaGemi-AES Virtual Machine & Base16 Codec ---

ALPHABET = "哈基米喔南北綠豆阿西嘎嗨呀庫椰果"  # 16-character Base16 alphabet
CHAR_TO_NIBBLE = {ch: idx for idx, ch in enumerate(ALPHABET)}

VALID_OPCODES = {"哈基米", "南北綠豆", "阿西嘎嗨呀庫", "椰果奶龍"}

# Standard 10-round NIST FIPS-197 AES-128 spell (40 opcodes, 11 round keys)
STANDARD_SPELL: list[str] = (
    ["椰果奶龍"]
    + ["哈基米", "南北綠豆", "阿西嘎嗨呀庫", "椰果奶龍"] * 9
    + ["哈基米", "南北綠豆", "椰果奶龍"]
)

BLOCK_SIZE = 16
SALT_SIZE = 16
IV_SIZE = 16
MAC_SIZE = 32
PBKDF2_ITERATIONS = 200_000


def validate_spell(spell: list[str]) -> list[str]:
    """Validate that a spell is non-empty, uses valid opcodes, and mixes round keys."""
    if not spell:
        raise ValueError("Spell must not be empty")
    invalid = [op for op in spell if op not in VALID_OPCODES]
    if invalid:
        raise ValueError(f"Unknown HaGemi opcode(s): {', '.join(invalid)}")
    if spell.count("椰果奶龍") < 1:
        raise ValueError("Spell must contain at least one '椰果奶龍' (AddRoundKey) opcode")
    return spell


def load_spell_file(path: str | Path) -> list[str]:
    """Load and validate a custom spell file (comments starting with '#' ignored)."""
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"Spell file not found: {p}")
    if not p.is_file():
        raise ValueError(f"Spell path is not a regular file: {p}")

    lines: list[str] = []
    for raw_line in p.read_text(encoding="utf-8").splitlines():
        clean = raw_line.split("#", 1)[0].strip()
        if clean:
            lines.append(clean)
    tokens = [tok for tok in re.split(r"[\s,]+", " ".join(lines)) if tok]
    return validate_spell(tokens)


def run_block(
    block: bytes,
    key: bytes,
    spell: list[str] = STANDARD_SPELL,
    decrypt: bool = False,
) -> bytes:
    """Encrypt or decrypt a single 16-byte block using the HaGemi-AES VM."""
    if len(block) != BLOCK_SIZE:
        raise ValueError(f"Block must be {BLOCK_SIZE} bytes, got {len(block)}")
    validate_spell(spell)

    rk_count = spell.count("椰果奶龍")
    round_keys = expand_key(key, rk_count)
    state = list(block)

    ops = list(reversed(spell)) if decrypt else spell
    rk_idx = rk_count - 1 if decrypt else 0

    for op in ops:
        if op == "哈基米":
            state = sub_bytes(state, inv=decrypt)
        elif op == "南北綠豆":
            state = shift_rows(state, inv=decrypt)
        elif op == "阿西嘎嗨呀庫":
            state = mix_columns(state, inv=decrypt)
        elif op == "椰果奶龍":
            state = add_round_key(state, round_keys[rk_idx])
            rk_idx += -1 if decrypt else 1
        else:
            raise ValueError(f"Unknown HaGemi opcode: {op}")
    return bytes(state)


# --- 5. Padding, KDF, Authenticated CBC & Password File Security ---


def pkcs7_pad(data: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len] * pad_len)


def pkcs7_unpad(data: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    if not data or len(data) % block_size != 0:
        raise ValueError("Invalid padded data length")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > block_size:
        raise ValueError("Invalid PKCS#7 padding length")
    if not hmac.compare_digest(data[-pad_len:], bytes([pad_len] * pad_len)):
        raise ValueError("Invalid PKCS#7 padding bytes")
    return data[:-pad_len]


def derive_keys(password: bytes, salt: bytes) -> tuple[bytes, bytes]:
    """Derive (16-byte AES-128 enc_key, 32-byte HMAC-SHA256 mac_key) via PBKDF2-HMAC-SHA256."""
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        password,
        salt,
        PBKDF2_ITERATIONS,
        dklen=48,
    )
    return dk[:16], dk[16:]


def encode_hakimi(raw: bytes) -> str:
    """Encode raw bytes into '喔<Base16 哈基米>曼波' format."""
    body = "".join(ALPHABET[b >> 4] + ALPHABET[b & 0x0F] for b in raw)
    return f"喔{body}曼波"


def decode_hakimi(text: str) -> bytes:
    """Decode '喔<Base16 哈基米>曼波' text back into raw bytes."""
    stripped = text.strip()
    if not (stripped.startswith("喔") and stripped.endswith("曼波")):
        raise ValueError("Invalid ciphertext format: must start with '喔' and end with '曼波'")

    body = re.sub(r"\s+", "", stripped[1:-2])
    if not body or len(body) % 2 != 0:
        raise ValueError("Invalid ciphertext payload length")

    out = bytearray(len(body) // 2)
    try:
        for i in range(0, len(body), 2):
            out[i // 2] = (CHAR_TO_NIBBLE[body[i]] << 4) | CHAR_TO_NIBBLE[body[i + 1]]
    except KeyError as exc:
        raise ValueError(f"Invalid character in ciphertext payload: {exc.args[0]!r}") from None
    return bytes(out)


def encrypt_bytes(
    plaintext: bytes,
    password: bytes,
    spell: list[str] = STANDARD_SPELL,
) -> str:
    """Encrypt arbitrary bytes with PBKDF2 + AES-128-CBC + HMAC-SHA256 (Encrypt-then-MAC)."""
    validate_spell(spell)
    if not password:
        raise ValueError("Password must not be empty")

    salt = os.urandom(SALT_SIZE)
    iv = os.urandom(IV_SIZE)
    enc_key, mac_key = derive_keys(password, salt)

    padded = pkcs7_pad(plaintext, BLOCK_SIZE)
    ct_blocks: list[bytes] = []
    prev = iv
    for i in range(0, len(padded), BLOCK_SIZE):
        blk = padded[i : i + BLOCK_SIZE]
        xored = bytes(a ^ b for a, b in zip(blk, prev))
        enc_blk = run_block(xored, enc_key, spell, decrypt=False)
        ct_blocks.append(enc_blk)
        prev = enc_blk

    ct = b"".join(ct_blocks)
    tag = hmac.new(mac_key, salt + iv + ct, hashlib.sha256).digest()
    return encode_hakimi(salt + iv + ct + tag)


def decrypt_bytes(
    cipher_text: str,
    password: bytes,
    spell: list[str] = STANDARD_SPELL,
) -> bytes:
    """Authenticate and decrypt a '喔...曼波' ciphertext back to raw bytes."""
    validate_spell(spell)
    if not password:
        raise ValueError("Password must not be empty")

    blob = decode_hakimi(cipher_text)
    min_len = SALT_SIZE + IV_SIZE + BLOCK_SIZE + MAC_SIZE
    if len(blob) < min_len or (len(blob) - (SALT_SIZE + IV_SIZE + MAC_SIZE)) % BLOCK_SIZE != 0:
        raise ValueError("Corrupted ciphertext: unexpected payload size")

    salt = blob[:SALT_SIZE]
    iv = blob[SALT_SIZE : SALT_SIZE + IV_SIZE]
    ct = blob[SALT_SIZE + IV_SIZE : -MAC_SIZE]
    tag = blob[-MAC_SIZE:]

    enc_key, mac_key = derive_keys(password, salt)
    expected_tag = hmac.new(mac_key, salt + iv + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(expected_tag, tag):
        raise ValueError("Authentication failed: wrong password or corrupted ciphertext")

    pt_blocks: list[bytes] = []
    prev = iv
    for i in range(0, len(ct), BLOCK_SIZE):
        blk = ct[i : i + BLOCK_SIZE]
        dec_blk = run_block(blk, enc_key, spell, decrypt=True)
        pt_blocks.append(bytes(a ^ b for a, b in zip(dec_blk, prev)))
        prev = blk

    return pkcs7_unpad(b"".join(pt_blocks), BLOCK_SIZE)


def load_password_file(path: str | Path) -> bytes:
    """Load password bytes from a file, enforcing strict 0600 permissions."""
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"Password file not found: {p}")

    st = p.stat()
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"Password path is not a regular file: {p}")

    perm = stat.S_IMODE(st.st_mode)
    if perm != 0o600:
        raise PermissionError(
            f"Password file '{p}' has permissions {perm:04o}; expected 0600 (run: chmod 600 {p})"
        )

    password = p.read_bytes().rstrip(b"\r\n")
    if not password:
        raise ValueError(f"Password file '{p}' is empty")
    return password
