# Security policy

## Reporting a vulnerability

Please report security issues privately by email to the corresponding
author (see the Authors section of `README.md`) instead of opening a
public issue. Include a minimal reproduction using **fake** secrets only.

## Fixture secrets are fake

All key-shaped values under `experiments/samples/` are synthetic
placeholders planted for benchmarking. The `competitor/` set carries a
literal `FAKE` marker; the `competitor-defaked/` set deliberately does
not (same lengths, marker replaced), so GitHub secret scanning and
similar tools will flag those files. They are not real credentials and
must not be copied into other projects.

Quoted context rows in `experiments/fp_semantic_readjudication_rows.json`
come from public repositories and are kept for adjudication provenance;
if you believe any quoted value is a real, live credential, please
report it as above so it can be redacted.
