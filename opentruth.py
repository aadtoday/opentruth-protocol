"""Deterministic evidence integrity checks, not truth classification."""
import hashlib
import json
import argparse
from collections import defaultdict

def fingerprint(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8")).hexdigest()

def audit(sources):
    seen = defaultdict(list)
    changes = []
    for source in sources:
        digest = fingerprint(source["content"])
        seen[digest].append(source["id"])
        if source.get("previous_hash") and source["previous_hash"] != digest:
            changes.append(source["id"])
    return {"changed": changes, "duplicates": [ids for ids in seen.values() if len(ids)>1], "fingerprints": dict(seen)}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input")
    args = parser.parse_args()
    with open(args.input, encoding="utf-8") as f:
        print(json.dumps(audit(json.load(f)), indent=2))

if __name__ == "__main__":
    main()
