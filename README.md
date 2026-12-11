# HaGemi-AES

NIST FIPS-197 compliant AES-128 virtual machine using **哈基米** opcodes and 16-character Base16 encoding (`喔...曼波`), implemented purely with the Python 3 standard library.

## Architecture

| File | Purpose |
| --- | --- |
| `hagemi_aes.py` | Core GF($2^8$) arithmetic, dynamic S-Box, NIST AES-128 key schedule & VM, PBKDF2-HMAC-SHA256 + AES-128-CBC + HMAC-SHA256 container, `喔...曼波` codec, and `0600` password loader. |
| `encrypt.py` | Formal CLI to encrypt arbitrary files (text or binary) using a `0600`-permission password file. |
| `decrypt.py` | Formal CLI to authenticate and decrypt `.haes` files using a `0600`-permission password file. |

### Opcode Mapping

| Opcode | AES-128 Operation |
| --- | --- |
| `哈基米` | `SubBytes` / `InvSubBytes` |
| `南北綠豆` | `ShiftRows` / `InvShiftRows` |
| `阿西嘎嗨呀庫` | `MixColumns` / `InvMixColumns` |
| `椰果奶龍` | `AddRoundKey` |

The default `STANDARD_SPELL` executes standard 10-round NIST FIPS-197 AES-128 (40 opcodes, 11 round keys) and passes the official FIPS-197 Appendix B test vector.

### Authenticated Ciphertext Format

Every encrypted payload is stored as:

```text
salt (16 B) || iv (16 B) || AES-128-CBC-PKCS7(plaintext) || HMAC-SHA256(salt || iv || ct) (32 B)
```

- **Key Derivation**: `PBKDF2-HMAC-SHA256` (`200,000` iterations) deriving a 16-byte encryption key and 32-byte MAC key.
- **Integrity**: Encrypt-then-MAC (`HMAC-SHA256`), verified in constant time before decryption.
- **Encoding**: Base16 over the 16-character alphabet `哈基米喔南北綠豆阿西嘎嗨呀庫椰果`, wrapped in `喔...曼波`.

## Usage

### 1. Create a `0600` Password File

Both `encrypt.py` and `decrypt.py` strictly require the password file to have `0600` permissions (owner read/write only):

```bash
printf '%s\n' 'HakimiManbo12345' > password.txt
chmod 600 password.txt
```

### 2. Encrypt a File

```bash
# Writes secret.txt.haes by default
python3 encrypt.py password.txt secret.txt

# Specify an output path or write ciphertext to stdout
python3 encrypt.py password.txt secret.txt -o custom.haes
python3 encrypt.py password.txt secret.txt -o -
```

### 3. Decrypt a File

```bash
# Strips .haes (writes secret.txt) or appends .dec; refuses to overwrite unless -f is passed
python3 decrypt.py password.txt secret.txt.haes -o restored.txt

# Overwrite existing destination file
python3 decrypt.py password.txt secret.txt.haes -f

# Stream decrypted bytes directly to stdout
python3 decrypt.py password.txt secret.txt.haes -o -
```

### 4. Custom Spells (Optional)

Pass `--spell <spell_file>` to both `encrypt.py` and `decrypt.py` with whitespace- or comma-separated opcodes (`#` comments are ignored; at least one `椰果奶龍` is required):

```text
# Custom 2-round spell
椰果奶龍
哈基米 南北綠豆 阿西嘎嗨呀庫 椰果奶龍
哈基米 南北綠豆 椰果奶龍
```

```bash
python3 encrypt.py password.txt secret.txt --spell my_spell.txt
python3 decrypt.py password.txt secret.txt.haes --spell my_spell.txt -o restored.txt
```

## Python Library Example

```python
from hagemi_aes import STANDARD_SPELL, decrypt_bytes, encrypt_bytes, run_block

# NIST FIPS-197 Appendix B single-block test vector
pt = bytes.fromhex("3243f6a8885a308d313198a2e0370734")
key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
ct = run_block(pt, key, STANDARD_SPELL, decrypt=False)
assert ct.hex() == "3925841d02dc09fbdc118597196a0b32"

# Authenticated file/bytes encryption
token = encrypt_bytes("市場崩盤了，但哈基米永遠不會背叛你喵".encode("utf-8"), b"HakimiManbo12345")
assert decrypt_bytes(token, b"HakimiManbo12345").decode("utf-8") == "市場崩盤了，但哈基米永遠不會背叛你喵"
```
