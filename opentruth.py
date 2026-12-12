"""Local evidence integrity checks; matching hashes do not establish truth."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "0.1"
HASH_ALGORITHM = "sha256-utf8"
MAX_FILE_BYTES = 10 * 1024 * 1024
MAX_SOURCES = 5_000
MAX_CONTENT_BYTES = 1024 * 1024
HASH_PATTERN = re.compile(r"[0-9a-f]{64}\Z")


def fingerprint(content: str) -> str:
    """Hash the exact UTF-8 bytes; no whitespace or Unicode normalization."""
    if not isinstance(content, str):
        raise TypeError("content must be a string")
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def _sources(document: Any) -> list[dict[str, Any]]:
    if isinstance(document, dict):
        if document.get("schema_version") != SCHEMA_VERSION:
            raise ValueError("schema_version must be '0.1'")
        document = document.get("sources")
    if not isinstance(document, list):
        raise ValueError("input must be a sources array or a versioned document")
    if len(document) > MAX_SOURCES:
        raise ValueError(f"at most {MAX_SOURCES} sources are supported")
    ids: set[str] = set()
    for index, source in enumerate(document):
        location = f"sources[{index}]"
        if not isinstance(source, dict):
            raise ValueError(f"{location} must be an object")
        source_id = source.get("id")
        if not isinstance(source_id, str) or not source_id or len(source_id) > 256 or any(ord(c) < 32 for c in source_id):
            raise ValueError(f"{location}.id must be a nonempty string of up to 256 characters without control characters")
        if source_id in ids:
            raise ValueError(f"duplicate source id: {source_id}")
        ids.add(source_id)
        content = source.get("content")
        if not isinstance(content, str) or not content:
            raise ValueError(f"{location}.content must be nonempty text of at most 1 MiB")
        try:
            content_bytes = content.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError(f"{location}.content must be valid Unicode text") from exc
        if len(content_bytes) > MAX_CONTENT_BYTES:
            raise ValueError(f"{location}.content must be nonempty text of at most 1 MiB")
        if "previous_hash" in source and (
            not isinstance(source["previous_hash"], str) or not HASH_PATTERN.fullmatch(source["previous_hash"])
        ):
            raise ValueError(f"{location}.previous_hash must be a lowercase SHA-256 hex digest")
    return document


def audit(document: Any) -> dict[str, Any]:
    """Compare exact text snapshots without fetching URLs or judging factual accuracy."""
    sources = _sources(document)
    seen: dict[str, list[str]] = defaultdict(list)
    changes: list[str] = []
    by_id: dict[str, str] = {}
    for source in sources:
        digest = fingerprint(source["content"])
        source_id = source["id"]
        by_id[source_id] = digest
        seen[digest].append(source_id)
        if "previous_hash" in source and source["previous_hash"] != digest:
            changes.append(source_id)
    fingerprints = {digest: sorted(ids) for digest, ids in sorted(seen.items())}
    duplicates = sorted((ids for ids in fingerprints.values() if len(ids) > 1), key=lambda ids: ids[0])
    return {
        "schema_version": SCHEMA_VERSION,
        "hash_algorithm": HASH_ALGORITHM,
        "changed": sorted(changes),
        "duplicates": duplicates,
        "fingerprints": fingerprints,
        "source_hashes": dict(sorted(by_id.items())),
    }


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise ValueError(f"non-JSON numeric value: {value}")


def load_document(path: Path) -> Any:
    with path.open("rb") as handle:
        raw = handle.read(MAX_FILE_BYTES + 1)
    if len(raw) > MAX_FILE_BYTES:
        raise ValueError("input file exceeds 10 MiB")
    return json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique_keys, parse_constant=_reject_constant)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="local JSON file; no URLs are fetched")
    args = parser.parse_args(argv)
    try:
        result = audit(load_document(args.input))
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        print(f"Invalid input: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
