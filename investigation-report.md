# Phishing Email Analysis & SOC Investigation Report

## 1. Executive Summary

A simulated phishing email impersonating Northstar Services IT Support was investigated. The message claimed that an employee's Microsoft 365 account required urgent verification to avoid temporary suspension.

Static review of the sample email identified inconsistent sender-related headers, failed SPF and DMARC results, no DKIM signature, urgency-based wording, and a suspicious hyperlink. Simulated email gateway logs showed three targeted recipients: two messages delivered and one blocked. Simulated web proxy logs recorded one visit to the suspicious destination and a subsequent credential-submission event for the same lab user.

**Assessment:** The synthetic evidence is consistent with a credential-phishing attempt. The scenario models one potentially compromised account. These are simulated findings, not observations from a real organization or production environment.

## 2. Scope and Evidence

Files reviewed:
- `suspicious_email.eml` — synthetic raw email sample.
- `email_logs.csv` — synthetic email gateway events.
- `web_proxy_logs.csv` — synthetic web proxy events.
- `indicators.csv` — defanged indicators.
- `timeline.csv` — simulated event timeline.

All names, domains, addresses, timestamps, and events are fictional. The `.example` domain and `203.0.113.0/24` documentation IP range are reserved for examples.

## 3. Email Overview

| Field | Observed sample value |
|---|---|
| Subject | ACTION REQUIRED: Mailbox access verification |
| Display name | Northstar IT Support |
| From | `it-support@northstar.example` |
| Return-Path | `bounce@mailer-notice.example` |
| Reply-To | `account-help@northstar-verify.example` |
| Recipient | `employee1@northstar.example` |
| Message-ID | `<lab-phish-20261213-001@mailer-notice.example>` |
| Attachment | None in the sample |
| Link text | Verify Mailbox |
| Defanged destination | `hxxp://northstar-account-check[.]example/verify` |

## 4. Header and Authentication Analysis

### Sender identity

The visible From address appears to use the fictional organization's domain. However, the Return-Path and Reply-To fields use different domains.

| Header | Value | Observation |
|---|---|---|
| From | `it-support@northstar.example` | Claims to represent internal IT |
| Return-Path | `bounce@mailer-notice.example` | Different sender domain |
| Reply-To | `account-help@northstar-verify.example` | Replies routed to another domain |

**Finding:** The mismatch is suspicious and is consistent with possible sender impersonation. Header differences alone should be interpreted with the organization's legitimate mail-routing configuration in mind.

### Authentication results recorded in the sample

| Control | Sample result | Meaning |
|---|---|---|
| SPF | Fail | Sending host was not authorized by the sample's SPF result |
| DKIM | None | No DKIM signature was reported |
| DMARC | Fail | The sample reports DMARC failure |

These values are written into the synthetic email artifact for training. They have not been independently validated against a real mail server.

## 5. URL Analysis

- Display text: `Verify Mailbox`
- Defanged destination: `hxxp://northstar-account-check[.]example/verify`
- Scheme: HTTP in the synthetic sample
- Domain relationship: Does not match the apparent sender domain

**Finding:** The mismatch between the displayed sender identity and the link domain, combined with the urgency of the message, is a phishing indicator.

The link was treated as text and was not opened. The `.example` domain is reserved for documentation and is not intended to host a real service.

## 6. Attachment Analysis

No file attachment is present in the supplied synthetic `.eml` sample. The message relies on a hyperlink as its simulated credential-harvesting lure.

This finding applies only to the provided sample; it does not establish that other campaign messages would also be attachment-free.

## 7. Social Engineering Analysis

| Email wording / feature | Why it is suspicious |
|---|---|
| "ACTION REQUIRED" | Attempts to create urgency |
| "mailbox access will be suspended" | Uses fear of losing access |
| "within 30 minutes" | Imposes an artificial deadline |
| "Dear User" | Generic greeting rather than personalized communication |
| "Verify Mailbox" | Encourages the recipient to follow an untrusted link |

## 8. SIEM Log Scoping

### Email gateway

The simulated email gateway dataset records:
- `employee1@northstar.example` — delivered.
- `employee2@northstar.example` — delivered.
- `employee3@northstar.example` — blocked.

**Scope:** Three recipients targeted; two delivered; one blocked.

### Web proxy

The simulated proxy dataset records one visit by `employee1` to the defanged phishing domain (represented as a safe `.example` URL in the CSV), followed by a credential-submission event.

**Assessment:** Within this synthetic scenario, `employee1` is treated as the potentially compromised account. In a real investigation, analysts would corroborate the event with identity-provider sign-in logs, endpoint telemetry, and authentication records before confirming compromise.

## 9. Summary of Indicators

1. Sender identity inconsistency.
2. SPF failure recorded in the sample.
3. No DKIM signature reported.
4. DMARC failure recorded in the sample.
5. Suspicious external-looking URL.
6. Urgent account-suspension language.
7. Generic greeting.
8. Simulated credential-submission event in proxy logs.

## 10. Incident Assessment

**Classification:** Suspected credential phishing  
**Severity:** High in the simulated scenario because a credential-submission event is present  
**Affected users:** Three targeted; one simulated user interaction  
**Evidence confidence:** Findings are internally consistent within the synthetic dataset; no real-world compromise is asserted.

## 11. Recommended Actions

1. Quarantine or remove the phishing message from recipient mailboxes.
2. Reset credentials for any user confirmed to have submitted credentials.
3. Revoke active sessions and refresh tokens where supported.
4. Review sign-in logs for unusual locations, devices, MFA changes, and session activity.
5. Block the confirmed malicious domain through approved email and web security controls, after validation.
6. Search for other messages with the same sender, subject, Message-ID, and URL.
7. Notify affected users and reinforce phishing reporting procedures.
8. Preserve original email and relevant logs for investigation.

## 12. Conclusion

The synthetic investigation demonstrates how email header inspection, authentication results, URL review, and SIEM log correlation can be combined to identify and scope a phishing attempt. It also demonstrates the importance of separating confirmed evidence from assumptions and validating user compromise with additional telemetry.
