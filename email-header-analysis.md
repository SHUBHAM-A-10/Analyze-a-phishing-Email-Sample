# Email Header Analysis

## Purpose

Review the synthetic `.eml` sample for sender identity, routing, authentication, and message metadata.

## Header observations

| Header | Value | Analysis |
|---|---|---|
| From | `it-support@northstar.example` | Displayed as internal IT support |
| Return-Path | `bounce@mailer-notice.example` | Different domain from From |
| Reply-To | `account-help@northstar-verify.example` | Replies routed to a third domain |
| Subject | `ACTION REQUIRED: Mailbox access verification` | Urgency-based subject |
| Message-ID | `<lab-phish-20261213-001@mailer-notice.example>` | Uses the mailer-notice.example domain |
| Received source | `203.0.113.45` | Documentation-only IP address |

## Authentication results in the sample

```text
SPF: fail
DKIM: none
DMARC: fail
```

These are values embedded in the synthetic artifact. They are not the output of an independent live header analyzer.

## Analyst conclusion

The mismatched sender-related domains and authentication failures are suspicious. In a real case, analysts should inspect the complete Received chain, validate the sending infrastructure, and compare the results with approved organizational mail services.

## Safe handling

The URL in the email was not opened. The domain uses the reserved `.example` suffix. Preserve suspicious emails as original `.eml` files and analyze them in a controlled environment.
