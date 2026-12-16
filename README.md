# appsec-chain-lab

Multi-stage web application security lab demonstrating an IDOR-to-unauthorized-approval attack chain, patch remediation, and automated regression verification.

## Quickstart
1. Run PoC against unpatched lab service (see exploit/chain_poc.py).
2. Run automated regression suite: PYTHONPATH=. pytest -v
