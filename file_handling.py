"""File handling and cryptographic utilities"""

from __future__ import annotations

import hashlib
import hmac
import os
from pathlib import Path 
from typing import BinaryIO, Iterable

#Algorithms offered in the Ui. 
HASH_ALGORITHMS: tuple[str, ...] = ("sha256", "sha512", "sha1", "md5", "blake2b")

DEFAULT_ALGORITHMS: tuple[str, ...] =  ("sha256", "sha1", "md5")

CHUNK_SIZE = 1024 * 1024 # 1 MiB

def _new_hashers(algorithms:Iterable[str]) -> dict[str, "hashlib._Hash"]:
    chosen = [name for name in algorithms if name in HASH_ALGORITHMS]
    if not chosen:
        raise ValueError(f"No supported algorithms selected. Choose from {HASH_ALGORITHMS}.")
    return {name: hashlib.new(name) for name in chosen}

def normalize_digest(value:str) -> str:
    """Lowercase a pasted digest and strip whitespace, ``:`` and ``0x`` prefixes."""
    cleaned = "".join(value.split())
    if cleaned.lower().startswith("0x"):
        cleaned = cleaned[2:]
    return cleaned.replace(":", "").lower()

def hash_stream(stream: BinaryIO, algorithms: Iterable[str] = DEFAULT_ALGORITHMS)->dict:
    """Hash a binary file like object from its current position.
    Reads in chucks to keep memory usage low
    """
    hashers = _new_hashers(algorithms)
    while True:
        chunk = stream.read(CHUNK_SIZE)
        if not chunk:
            break
        for hasher in hashers.values():
            hasher.update(chunk)
    return {name: hasher.hexdigest() for name, hasher in hashers.items()}

def hash_bytes(data: bytes, algorithms: Iterable[str]= DEFAULT_ALGORITHMS)->dict:
    """Hash an in-memory byte string."""
    hashers = _new_hashers(algorithms)
    for hasher in hashers.values():
        hasher.update(data)
    return {name: hasher.hexdigest() for name, hasher in hashers.items()}

def hash_file(path: str | os.PathLike[str], algorithms: Iterable[str] = DEFAULT_ALGORITHMS)-> dict:
    """hash a file on disk by path."""
    file_path = Path(path)
    if not file_path.is_file():
        raise FileNotFoundError(f"Not a file:{file_path}")
    with file_path.open("rb") as handle:
        return hash_stream(handle, algorithms)

def file_metadata(pth:str | os.PathLike[str])->dict:
    """Return display metadat for a file on disk"""
    file_path = Path(pth)
    stat = file_path.stat()
    return{
        "name":file_path.name,
        "path":str(file_path.resolve()),
        "extension": file_path.suffix.lower() or ("none"),
        "size_bytes":stat.st_size,
        "size_readable":human_readable_size(stat.st_size),
        "modified":stat.st_mtime,
    }

def bytes_metadata(name:str, size:int, extension:str | None = None) ->dict:
    """Build the metadata dict for an uploaded file"""
    suffix = extension if extension is not None else Path(name). suffix
    return {
        "name": name,
        "extension": suffix.lower() or ("none"),
        "size_bytes":size,
        "size_readable":human_readable_size(size),
    }

def human_readable_size(size:int)-> str:
    """format a byte count as B / KB / MB / Gb."""
    value = float(size)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.2f} {unit}"
        value /= 1024
    return f"{value:.2f} TB"

def verify_hash(path:str | os.PathLike[str] | None, expected: str, algorithm:str = "sha256", data:bytes | None=None)->dict:
    """compare a file or byte string against an expected digest."""
    if algorithm not in HASH_ALGORITHMS:
        raise ValueError(f"Unsupported algorithm: {algorithm}")
    
    if data is not None:
        actual = hash_bytes(data, (algorithm,))[algorithm]
    elif path is not None:
        actual = hash_file(path, (algorithm,))[algorithm]
    else:
        raise ValueError("Provide either a path or raw data.")
    
    wanted = normalize_digest(expected)
    if not wanted:
        status = "empty"
        matched = False
    else:
        matched = hmac.compare_digest(wanted, actual)
        status = "match" if matched else "mismatch"
    
    return {
        "match":matched,
        "status":status,
        "algorithm":algorithm,
        "expected":wanted,
        "actual":actual,
        "expected_length_ok":len(wanted) == len(actual),
    }