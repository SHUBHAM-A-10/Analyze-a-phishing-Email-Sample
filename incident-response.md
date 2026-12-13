# Incident Response and Remediation Plan

## 1. Preparation

- Maintain an email reporting process and user awareness guidance.
- Ensure email gateway, identity provider, endpoint, and proxy logs are retained.
- Define approved procedures for message quarantine, account recovery, and IOC blocking.

## 2. Identification

- Review the original `.eml` headers and body.
- Validate SPF, DKIM, and DMARC results.
- Extract sender, Reply-To, Return-Path, Message-ID, and URL indicators.
- Search the email gateway for matching messages.
- Correlate recipients with proxy and identity-provider activity.

## 3. Containment

For a real incident, after validating the indicators:
- Quarantine matching messages from mailboxes.
- Block confirmed malicious URLs/domains through approved controls.
- Disable or temporarily restrict accounts when compromise is substantiated.
- Revoke active sessions and tokens where appropriate.
- Preserve evidence and record all response actions.

## 4. Eradication

- Remove phishing messages and related inbox rules if malicious rules are found.
- Investigate endpoint activity if a file was downloaded or executed.
- Review OAuth grants, MFA methods, forwarding rules, and suspicious sign-ins.
- Remove unauthorized persistence or access discovered during investigation.

## 5. Recovery

- Reset affected credentials through the approved identity process.
- Re-establish MFA and verify recovery methods.
- Monitor sign-ins and mailbox activity for recurrence.
- Confirm business services are functioning normally.

## 6. Lessons Learned

- Train employees to verify unexpected account warnings through a known IT channel.
- Improve email authentication enforcement and monitoring.
- Tune SIEM detections for sender-domain mismatches and suspicious URL clicks.
- Test reporting and response workflows periodically.

## Lab scenario mapping

The synthetic dataset models three targeted users, two delivered messages, one blocked message, one URL visit, and one credential-submission event. The response steps above are recommendations for a real incident; no production containment action was performed as part of this project.
