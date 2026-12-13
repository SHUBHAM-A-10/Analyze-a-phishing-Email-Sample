# Splunk Threat-Hunting Queries

These SPL examples are designed for the synthetic CSV datasets included in this repository. They assume the files have been ingested into a lab index named `phishing_lab` with suitable field extraction. Field names may need adjustment to match the actual Splunk sourcetype.

## 1. Identify targeted recipients

```spl
index="phishing_lab" sourcetype="email_gateway"
| search subject="*Mailbox access verification*"
| table _time sender recipient subject action message_id
| sort _time
```

Purpose: identify recipients and gateway actions for the simulated campaign.

## 2. Count email delivery actions

```spl
index="phishing_lab" sourcetype="email_gateway"
| search subject="*Mailbox access verification*"
| stats count by action
```

Purpose: summarize delivered and blocked messages.

## 3. Search proxy events for the suspicious domain

```spl
index="phishing_lab" sourcetype="web_proxy"
| search url="*northstar-account-check.example*"
| table _time user src_ip url action
| sort _time
```

Purpose: identify simulated users who accessed the suspicious destination.

## 4. Identify credential-submission events

```spl
index="phishing_lab" sourcetype="web_proxy" event="credential_submit"
| table _time user src_ip url event
| sort _time
```

Purpose: locate the synthetic credential-submission event for further investigation.

## 5. Correlate email recipients with proxy activity

```spl
index="phishing_lab"
| eval recipient_user=lower(replace(recipient,"@.*$",""))
| eval proxy_user=lower(user)
| stats values(recipient) as recipients
        values(action) as email_actions
        values(url) as urls
        values(event) as proxy_events
        by recipient_user
```

Purpose: demonstrate a simple user-level summary across normalized events. For a production correlation, normalize fields consistently and use an appropriate join or transaction strategy.

## 6. Search by sender

```spl
index="phishing_lab" sourcetype="email_gateway"
| search sender="*mailer-notice.example*"
| stats count values(recipient) as recipients by sender subject action
```

Purpose: scope messages from the synthetic sender domain.

## Expected lab observations

- Three targeted recipient records.
- Two delivered and one blocked email.
- One simulated URL visit.
- One simulated credential-submission event.

These expected results describe the included synthetic CSV data; they are not results from a live Splunk instance.
