# OpenBSD Instance

This directory contains configuration for running the RLM Defense Harness
against the OpenBSD source tree.

## Quick Start

```bash
# From the OpenBSD src checkout root:
../../scripts/verify-harness.sh \
  --repo-root "$(pwd)" \
  --case-id openbsd-tcp-sack-invalid-seq \
  --focus-path sys/netinet
```

## Public Cases

- `openbsd-tcp-sack-invalid-seq` — TCP SACK block with invalid sequence number
  handling. Fix commit `0e8206e5`, targets `sys/netinet/tcp_input.c`.

## Customization

Set environment variables to override defaults:

```bash
export ROADRUNNER_ENDPOINT=http://127.0.0.1:8000/v1
export COYOTE_ENDPOINT=http://127.0.0.1:8001/v1
export FOCUS_PATHS="sys/netinet sys/net"
```
