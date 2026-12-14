# Phishing response playbook

## 01 / Intake and preservation
SOC analyst · Open a case with a UTC timestamp, owner, reporter, recipient and delivery status. Ask through a known channel whether the user clicked, downloaded, opened, signed in, approved MFA, sent data or transferred money. Record times and device names. Never ask for the password.

Preserve the original EML, full headers and message trace in restricted storage. Record source, collector, collection time, SHA-256 and each transfer. Analyze a copy. Keep remote content disabled. Avoid live links, active previews and public uploads of confidential evidence.

## 02 / Determine exposure
- Urgent / Credentials entered, MFA approved, suspicious execution, sensitive disclosure or payment reported. Page incident response and the relevant specialist immediately. Start containment while preserving evidence.
- Elevated / A link was visited or an attachment opened with impact unclear. Get proxy, identity and endpoint records promptly. Escalate if execution, credential exposure or unauthorized activity appears.
- Routine / Delivery only or quarantine before delivery. Check for other recipients and interactions. Raise priority for broad distribution or privileged targets. Missing logs leave exposure unresolved.

## 03 / Inspect the message
Compare From, display name, Reply-To and Return-Path. Identify the receiving system using gateway records. Start with its Received line and distinguish earlier unverified hops. Record Message-ID, sender IP, timestamps and recipients.

Use trusted receiver results. Compare successful SPF MailFrom and DKIM signing domains to From under the applicable alignment policy. Check every signature. Record DMARC separately. Consider forwarding and third-party senders before deciding.

Compare visible URL text with the actual host and path offline. Defang shared indicators. Record filenames, final extensions, MIME types, byte signatures, decoded sizes and SHA-256. Route uncertain files to an approved isolated analysis service.

## 04 / Scope the campaign
Messaging team · Start with Message-ID, then expand to sender, subject variants, destination host, path and attachment hash. Search the surrounding day and widen as evidence warrants. Count delivered, held and removed copies separately. Correlate each recipient with proxy, sign-in and endpoint events. Distinguish automated link inspection from user activity.

# Containment and recovery

## 05 / Contain by exposure
- Mail / Preserve a representative copy and the search results. With authorization, quarantine matching messages and verify removal counts. Check shared hosting and legitimate senders before applying narrow blocks. Record the owner, review date and rollback steps.
- Click / Check redirects, downloads, browser activity and endpoint alerts. Ask what the user saw and submitted. If exposure is uncertain, involve the identity team and document the gap.
- Identity / For suspected credential or token exposure, restrict access as appropriate, revoke sessions and tokens, and reset credentials through a verified channel on a trusted device. Review MFA methods, recovery details, app consent, forwarding, inbox rules, delegated access and sent mail. Preserve evidence before removing unauthorized changes.
- Endpoint / If execution is suspected, coordinate isolation through endpoint response, preserve telemetry and investigate related activity. Remove confirmed artifacts or rebuild under policy. Verify endpoint health before reconnecting.
- Money or data / Notify the incident lead and finance or privacy team immediately. Use a verified bank contact for payment recall. Let designated teams assess notification obligations.

## 06 / Recover and verify
Incident lead · Reconcile delivery and quarantine totals. Confirm affected users can sign in securely and unauthorized sessions and persistence have been addressed. Review new forwarding rules, unusual sign-ins, outbound mail and repeat deliveries over a documented monitoring window. Reopen if activity recurs.

Release a legitimate message only after independent verification. Reverse unnecessary blocks and notify the reporter through a trusted channel. If evidence is missing, assign a follow-up owner and deadline.

## 07 / Close or hand off
Record the verdict, confidence, evidence links, affected users and devices, UTC timeline, actions and approvals, residual uncertainty and recovery checks. Close when scope is reconciled, containment is verified or unnecessary, and remaining risk has an accountable owner. Assign one prevention improvement and a review date.

## Example handoff / ORB002
Urgent · One user reported password disclosure on WS07. One blocked sign-in is visible. Identity response owns session revocation and access review. Messaging owns the search for both check[.]example paths. Keep the incident open pending verification of containment and account activity.
