A DNSKEY line is flags, protocol 3, an algorithm, and a Base64 public key, and an Ed25519 key is 32 octets.

![Checks](https://github.com/bde-labs/dnskey-rr-check/actions/workflows/checks.yml/badge.svg)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)
![Zero dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen)
![MIT](https://img.shields.io/badge/license-MIT-blue)

## Quickstart

```sh
uvx --from git+https://github.com/bde-labs/dnskey-rr-check dnskey-rr-check samples/clean-dnskey.txt
pipx install git+https://github.com/bde-labs/dnskey-rr-check
python3 -B -m dnskey_rr_check samples/clean-dnskey.txt
```

The last command prints:

```text
flags 257
protocol 3
algorithm 15 ED25519
key-octets 32
```

## What it checks

The tool checks flags, protocol, algorithm status, canonical Base64, and public-key length. The published lengths for algorithms 13, 14, 15, and 16 are 64, 96, 32, and 57 octets respectively. Flags 0 is legal presentation and is not a zone key.

## Scope and non-goals

The input is one saved presentation line, optionally starting with DNSKEY. It does not accept owner names, TTLs, classes, comments, or multiline records. It does not query DNS, compute a key tag, or parse private-algorithm prefixes.

## Contributing

Issues, fixtures, and pull requests are welcome. Run `bash check` before submitting changes.
