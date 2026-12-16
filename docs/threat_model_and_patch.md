# Threat Model & Patch Verification

## Attack Chain
1. IDOR on GET /api/invoices/<id>: Any bearer token can fetch invoices belonging to other owners.
2. Broken Role & State Check on POST /api/invoices/<id>/approve: Any user can approve invoices, supply arbitrary status values, and re-approve already-approved items.

## Remediation
- Enforce object ownership (`row.owner == actor.user`) for non-approver reads and scope list queries by owner.
- Restrict /api/invoices/<id>/approve to role == approver, require status == draft, and ignore client-supplied status fields.
- Verify both vulnerable and fixed behavior with automated regression tests in tests/test_chain.py.
