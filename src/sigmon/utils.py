import hashlib
import os
import tempfile

from pathlib import Path

def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def atomic_write(path: Path, data: bytes) -> None:
    path = path.resolve()

    with tempfile.NamedTemporaryFile(mode="wb", dir=path.parent, delete=False) as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
        tmp = f.name

    try:
        os.replace(tmp, path)
    except:
        try:
            os.remove(tmp)
        except OSError:
            pass

        raise


def systemd_escape(path: str) -> str:
    valid = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789:_."
    result = []

    for i, c in enumerate(path.encode()):
        if c == ord('/'):
            result.append("-")
        elif c in valid and not (i == 0 and c == ord('.')):
            result.append(chr(c))
        else:
            result.append(f"\\x{c:02x}")

    return "".join(result)
