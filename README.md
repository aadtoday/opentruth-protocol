# OpenTruth Protocol

An experimental, open-source format and Python tool for checking **text snapshot integrity**. It gives newsrooms a common way to exchange SHA-256 fingerprints, identify identical supplied text, and detect changes against a recorded prior hash. It does **not** judge factual truth or source independence.

## Try it locally

Requires Python 3.10 or newer. No account, API key, network access, or paid service is needed.

```bash
python opentruth.py examples/v0.1.json
python -m unittest discover -s tests
```

Install the optional command-line entry point with `python -m pip install .`, then run `opentruth examples/v0.1.json`. The original unversioned array in `example.json` still works.

## For another newsroom

1. Save text snapshots locally with unique, stable IDs. Keep provenance and publication rights in your own editorial records.
2. Send a JSON document following [`schemas/v0.1/input.schema.json`](schemas/v0.1/input.schema.json). `content` is processed locally and never included in the output.
3. Store each returned `source_hashes` value. On a later snapshot, send that value as `previous_hash` to detect a change.
4. Treat `duplicates` as matching text only. Review sources and claims with humans before publishing conclusions.

The precise rules, output format, and privacy limits are in the [v0.1 draft specification](docs/protocol-v0.1.md). See [roadmap](ROADMAP.md), [contributing](CONTRIBUTING.md), and [security](SECURITY.md). The protocol is not yet a fact-checking API, crawler, or certification scheme.
