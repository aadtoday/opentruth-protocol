# OpenTruth Protocol v0.1 (draft)

This document specifies a small, local **evidence integrity** exchange format. It does not decide whether a statement is true, independent, lawfully reusable, or newsworthy. Implementations MUST NOT label a matching hash as fact verification.

## Input

The preferred input is a UTF-8 JSON object with `schema_version: "0.1"` and a `sources` array. See [`input.schema.json`](../schemas/v0.1/input.schema.json) and [`examples/v0.1.json`](../examples/v0.1.json). The Python CLI also accepts the original bare array for compatibility; new integrations SHOULD use the versioned object.

Each source MUST have:

- `id`: unique within the document, 1–256 Unicode characters, without control characters. Use a stable, namespaced identifier such as `news.example:article-42` when exchanging data across organizations.
- `content`: nonempty text. This is the exact text snapshot to fingerprint; retain original source, capture time, and rights information in your own system. v0.1 does not certify provenance.

`previous_hash` is optional. If present, it MUST be a 64-character lowercase hexadecimal SHA-256 digest of a previously stored text snapshot. Omitting it means “no comparison available”, not “unchanged”. Other source fields may be carried by senders but are ignored by this implementation. No URL is fetched.

The CLI limits the whole file to 10 MiB, each `content` to 1 MiB of UTF-8, and a batch to 5,000 sources. Duplicate JSON keys and duplicate source IDs are rejected. A JSON Schema cannot express the byte limits or uniqueness of source IDs; consumers MUST enforce them separately.

## Fingerprint calculation

`sha256-utf8` means SHA-256 over the **exact UTF-8 bytes** of `content`. No trimming, HTML parsing, case folding, Unicode normalization, or line-ending conversion occurs. Consequently, a single punctuation or whitespace change changes the digest. Two visually similar Unicode strings may have different digests.

## Output

See [`output.schema.json`](../schemas/v0.1/output.schema.json). The tool emits only IDs and hashes, not `content`:

- `schema_version`: `"0.1"`.
- `hash_algorithm`: `"sha256-utf8"`.
- `source_hashes`: source ID to current digest.
- `fingerprints`: current digest to IDs that share it.
- `duplicates`: groups of at least two IDs with identical bytes.
- `changed`: IDs whose supplied `previous_hash` differs from their current digest.

Lists and map keys are sorted so reordering input sources does not change the JSON result. The CLI writes results to stdout, errors to stderr, and exits 0 on success or 2 for invalid input. A different hash proves only that the text snapshot differs; an equal hash proves only byte identity for the supplied text. Duplicate groups do not prove that media outlets independently reported the same event.

## Privacy and trust boundary

Processing is local. Do not publish confidential text, personal data, or sensitive IDs. Even hashes of short or predictable text can permit dictionary guesses. Treat output sharing as an editorial and privacy decision. The protocol does not authenticate the origin of a source or its `previous_hash`; applications that need that must add signatures and trusted capture records in a later version.
