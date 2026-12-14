# Phishing & Email Header Investigation

**Security operations lab · Python 3.10+ · Offline · Synthetic evidence**

A benefits email passed SPF, DKIM and DMARC. A maintenance digest failed SPF. Which one warrants an immediate call to the identity team?

[Download the four-page PDF](Phishing-Investigation.pdf) · [Read the investigation](docs/investigation.md) · [Open the response playbook](docs/playbook.md) · [Inspect the evidence](reports/evidence.json)

## Findings

| Case | Gateway DMARC | Analyst assessment | Recommended action |
|---|---|---|---|
| [001](samples/ORB001.eml) | Fail | Likely impersonation | Find and quarantine copies |
| [002](samples/ORB002.eml) | Pass | Likely phishing with reported password disclosure | Escalate immediately |
| [003](samples/ORB003.eml) | Pass | Suspicious invoice, inert attachment | Hold and verify independently |
| [004](samples/ORB004.eml) | Pass | Expected forwarded digest | Close with change record |
| [005](samples/ORB005.eml) | Unknown | Insufficient evidence | Request receiver logs |

The strongest evidence came from combining the **actual link destination** with a proxy record and a user interview. The benefits sender authenticated its own domain. That says nothing about whether Orbit authorized it to represent the company.

## Reproduce the analysis

Extract the project, open a terminal in the directory containing this README and run the following commands. On Windows, substitute `py -3` for `python` if needed. No packages, API keys or internet connection are required.

```sh
python investigate.py
python -m unittest -v
```

Expect five messages and 13 passing tests. Each run overwrites four generated files.

- [Cross-message evidence](reports/correlations.md) links repeated hosts and attachment hashes across cases. [Correlation code](correlate.py) matches the lab proxy’s HTTPS host and path independently of case labels. It assumes the supplied format and performs no redirect or URL normalization.
- [Triage table](reports/triage.md) compares domains and lists review flags.
- [Evidence JSON](reports/evidence.json) preserves raw-message hashes, routing headers, authentication results, URL comparisons, decoded attachment metadata and matching [simulated events](samples/events.csv).
- [Observable inventory](reports/observables.csv) includes defanged URLs, destination hosts and attachment hashes. It includes benign items. Never import it as a blocklist.

[Source](investigate.py) uses Python's email parser, HTMLParser, urllib.parse and hashlib. [Tests](test_investigate.py) cover misleading links, multiple signatures, missing and duplicate results, forwarding, exact matching and decoded bytes. The analyst assigns verdicts manually. Event case IDs are preassigned for this exercise.

## Trust model and limits

The fictional organization owns orbit.test. Its simulated gateway mx.orbit.test removes inbound claims using its own identity. The parser accepts exactly one result field from that gateway. A matching name alone cannot establish trust outside this controlled corpus.

SPF checks whether a sending host is authorized for an envelope identity. DKIM verifies a signature for a signing domain. DMARC requires at least one passing identity aligned with the visible From domain. This lab compares exact domains only. Relaxed alignment can match organizational domains. Gateway DMARC is displayed independently.

All authentication outcomes are simulated receiver observations. There are no real signatures, DNS evaluations, live URL requests or malware scans. The code handles the fixture syntax, plain HTTP(S) text and HTML anchor links. It does not resolve redirects, inspect archives, parse every authentication grammar or identify all obfuscation. Use only the supplied synthetic data. Never commit private mail or production logs.

## References

- [RFC 9989, sections 4.4–4.5](https://www.rfc-editor.org/rfc/rfc9989.html) covers identifier alignment and DMARC evaluation.
- [RFC 8601, section 7](https://www.rfc-editor.org/rfc/rfc8601.html#section-7) addresses trust and forged authentication results.
- [Microsoft phishing investigation playbook](https://learn.microsoft.com/security/operations/incident-response-playbook-phishing) informs the response workflow.
