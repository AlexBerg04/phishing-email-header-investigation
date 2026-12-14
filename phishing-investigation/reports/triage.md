# Message triage

Exact domain comparison against From. An asterisk marks a matching domain, regardless of authentication status. A dash means unavailable.

| Case | SPF | DKIM | Aligned pass | Gateway DMARC | Review flags |
|---|---|---|---|---|---|
| ORB001 | pass dispatch.example | pass dispatch.example | No | fail | Gateway reports DMARC failure · Reply-To differs from From domain · Displayed and destination hosts differ |
| ORB002 | pass orbit-benefits.test\* | pass orbit-benefits.test\* | Yes | pass | Displayed and destination hosts differ |
| ORB003 | pass ledger.test\* | pass ledger.test\* | Yes | pass | Reply-To differs from From domain · Review attachment extension · Multiple filename suffixes |
| ORB004 | fail orbit.test\* | pass orbit.test\* | Yes | pass | None |
| ORB005 | - | - | Unknown | unknown | Missing or ambiguous gateway evidence |
