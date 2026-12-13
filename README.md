# Analyze-a-phishing-Email-Sample
# Phishing Email Analysis & SOC Investigation Using Splunk

**Author:** Shubham Awati  
**Project Type:** Cybersecurity Internship / SOC Analyst Practical Project  
**Domain:** Cybersecurity – Security Operations Center (SOC)  
**Tools:** Splunk Enterprise, MXToolbox Email Header Analyzer, Windows  
**Investigation Type:** Phishing Detection, Email Forensics & Incident Response

---

## 1. Executive Summary

As part of this cybersecurity investigation, I analyzed a simulated phishing campaign impersonating an organization's internal IT Support team. The attackers used an urgent Office 365 password expiration notification to manipulate employees into clicking a suspicious password-reset link.

I performed static email analysis, examined raw email headers, reviewed SPF, DKIM and DMARC authentication results, extracted suspicious URLs, and investigated email gateway and web proxy logs using Splunk SIEM.

During the investigation, I identified three targeted employees. Two emails were successfully delivered, while one was blocked by the email security gateway.

Further analysis of web proxy logs identified suspicious activity associated with **priya.patel**, who accessed the phishing URL and submitted credentials through the simulated phishing page.

**Final Assessment:** The investigation identified a simulated credential-phishing incident involving one potentially compromised account.

## 2. Objectives

The primary objectives of this investigation were:

- Analyze suspicious emails and identify phishing characteristics.
- Examine email headers and detect sender impersonation.
- Verify SPF, DKIM and DMARC authentication results.
- Extract and investigate suspicious URLs.
- Identify targeted employees using Splunk SIEM.
- Correlate email gateway and web proxy logs.
- Determine whether users interacted with the phishing link.
- Identify potential account compromise.
- Recommend appropriate incident containment and remediation measures.

## 3. Tools & Technologies Used

| Tool / Technology | Purpose |
|---|---|
| Splunk Enterprise | SIEM log monitoring, investigation and correlation |
| MXToolbox | Email header analysis |
| Windows | Investigation environment |
| Email Header Analysis | Sender and authentication verification |
| CSV Log Analysis | Email gateway and proxy investigation |
| IOC Analysis | Identification and defanging of indicators |

### Investigation Techniques

1. Static Email Analysis
2. Email Header Forensics
3. SPF, DKIM and DMARC Verification
4. URL and Domain Analysis
5. Social Engineering Detection
6. SIEM Threat Hunting
7. Log Correlation
8. Incident Response and Remediation

---

## 4. Email Forensics & Header Analysis

I began the investigation by inspecting the suspicious `.eml` file to understand the sender identity, email routing information, authentication results and message content.

### 4.1 Sender Address and Spoofing Analysis

The sender-related email headers were examined to identify possible impersonation.

| Header | Email Address | Observation |
|---|---|---|
| From | support@yourcompany.com | Appears to be internal IT support |
| Return-Path | bounce@marketing-offers-xyz.com | Different external domain |
| Reply-To | admin-reset@secure-login-verify.net | Suspicious external reply address |

**Finding:**

The displayed sender address appears to belong to the organization's IT support team. However, the Return-Path and Reply-To addresses use different external domains.

This inconsistency is a strong phishing indicator and suggests possible sender impersonation.

### 4.2 Email Authentication Analysis

I reviewed the Authentication-Results header to identify email authentication failures.

| Authentication | Result | Analysis |
|---|---|---|
| SPF | FAIL | Sending IP was not authorized by the sample's SPF result |
| DKIM | NONE | No DKIM signature reported |
| DMARC | FAIL | The sample reports DMARC failure |

**Finding:**

The email failed SPF and DMARC authentication, and no DKIM signature was reported.

These results increase suspicion of sender spoofing.

*Note: These are the results recorded in the supplied email sample, not independently verified live DNS or mail-server results.*

### 4.3 Suspicious URL Analysis

The HTML content of the email contained a password-reset hyperlink.

**Displayed Link Text:** Reset Password Now

**Actual Destination:**

`hxxp://secure-login-verify[.]net`

**Suspicious Indicators:**

- External domain unrelated to the organization's apparent identity.
- HTTP rather than HTTPS.
- Password-reset request designed to capture credentials.
- Urgent language encouraging immediate interaction.

**Finding:**

The URL was classified as suspicious because it redirects users toward an unrelated external domain associated with the simulated phishing campaign.

The URL was inspected as text and was not opened.

### 4.4 Attachment Analysis

I inspected the provided `suspicious_email.eml` sample for attachments.

**Observations:**

- No file attachment was identified.
- The email uses an HTML hyperlink instead of an attached document.
- The hyperlink is the primary simulated credential-harvesting mechanism.

**Finding:**

No attachment-based threat was identified in the provided sample. However, the suspicious hyperlink indicates a potential credential-phishing attempt.

### 4.5 Language, Grammar and Social Engineering Analysis

I examined the email content for psychological manipulation and suspicious communication patterns.

| Email Content | Security Observation |
|---|---|
| URGENT | Creates immediate pressure |
| Password Expires in 2 Hours! | Artificial deadline |
| Avoid account lockout | Creates fear of losing access |
| Dear Employee | Generic greeting |
| Click below immediately | Encourages unverified action |

**Grammar and Spelling Analysis:**

No obvious spelling or grammatical errors were identified in the provided sample.

However, the generic greeting, threatening language and artificial urgency are suspicious social engineering characteristics.

**Finding:**

The attacker uses urgency and fear to influence employees into clicking the suspicious password-reset link.

### 4.6 Summary of Phishing Indicators

| No. | Indicator | Evidence |
|---|---|---|
| 1 | Sender Inconsistency | Different From, Return-Path and Reply-To domains |
| 2 | SPF Failure | SPF authentication failed |
| 3 | Missing DKIM | No DKIM signature |
| 4 | DMARC Failure | DMARC authentication failed |
| 5 | Suspicious URL | External password-reset domain |
| 6 | Urgent Language | Password expiration within two hours |
| 7 | Social Engineering | Threat of account lockout |
| 8 | Generic Greeting | Dear Employee |
| 9 | Attachment Analysis | No attachment identified |

**Overall Finding:** Multiple phishing characteristics were identified. The email should be treated as suspicious and escalated to the security team.

### 4.7 Online Email Header Analysis

**Tool Used:** MXToolbox Email Header Analyzer

**Purpose:** To review email routing information, sender identity and authentication results.

Results recorded in the supplied email sample:

- SPF: Fail
- DKIM: None
- DMARC: Fail

Additional suspicious observations:

- Different From and Return-Path domains.
- Suspicious Reply-To address.
- Reported originating IP: `192.0.2.145`.

**Conclusion:**

The sample contains several indicators of possible sender spoofing and credential phishing.

**Evidence:** `screenshots/email-header-analysis.png`

*The authentication values above are from the supplied sample. Add actual MXToolbox results and screenshots after independently analyzing the original email.*

---

## 5. SIEM Threat Hunting & Investigation Using Splunk

After completing the email forensics, I moved to SIEM investigation to determine the campaign's scope and identify whether any employees interacted with the suspicious link.

I used Splunk Enterprise to investigate simulated Email Gateway and Web Proxy logs.

### 5.1 Email Campaign Investigation – Email Gateway Logs

**Objective:** Identify the number of employees targeted by the phishing campaign and determine which messages were delivered or blocked.

**Splunk SPL Query:**

```spl
index="phishing_lab" subject="*Password Expires*"
| table timestamp sender recipient action
| sort timestamp
```

**Investigation Findings:**

The search identified three targeted employees.

| Employee | Email Status |
|---|---|
| rahul.sharma | Delivered |
| priya.patel | Delivered |
| amit.verma | Blocked |

**Analysis:**

- Three employees were targeted.
- Two phishing emails were successfully delivered.
- One email was blocked by the email gateway.

**Conclusion:**

The phishing campaign successfully reached two employee mailboxes. These accounts required further investigation to determine possible user interaction.

**Evidence:** `screenshots/splunk-email-scope.png`

### 5.2 User Interaction Investigation – Web Proxy Logs

**Objective:** Determine whether any targeted employee accessed the suspicious phishing URL.

**Splunk SPL Query:**

```spl
index="phishing_lab" url="*secure-login-verify.net*"
| table timestamp user src_ip url
| sort timestamp
```

**Investigation Findings:**

The web proxy investigation identified suspicious activity associated with:

| Parameter | Finding |
|---|---|
| Username | priya.patel |
| Source IP | 10.0.1.22 |
| Destination | secure-login-verify.net |
| Activity | Suspicious URL access |

Further investigation identified access to:

`/office365/submit-password`

The simulated logs recorded a credential-submission event associated with this user.

**Conclusion:**

The investigation identified priya.patel as the potentially compromised account within the simulated scenario.

**Evidence:** `screenshots/splunk-proxy-investigation.png`

### 5.3 Investigation Summary

| Investigation | Result |
|---|---|
| Total targeted employees | 3 |
| Emails delivered | 2 |
| Emails blocked | 1 |
| Suspicious URL visits | 1 |
| Credential submission | 1 |
| Potentially compromised account | priya.patel |

---

## 6. Indicators of Compromise (IOC)

The following indicators were extracted from the supplied investigation scenario.

| IOC Type | Indicator |
|---|---|
| Suspicious Domain | `secure-login-verify[.]net` |
| Sender Domain | `yourcompany[.]com` |
| Reply-To Domain | `secure-login-verify[.]net` |
| Originating IP | `192.0.2[.]145` |
| Suspicious URL | `hxxp://secure-login-verify[.]net` |
| Suspicious Path | `/office365/submit-password` |

**IOC Handling:** All indicators are documented in defanged format to reduce the risk of accidental interaction.

---

## 7. Containment & Remediation Actions

Based on the simulated investigation findings, I identified the following incident response actions.

### 7.1 Account Security

- Reset the affected employee's password through the approved identity management process.
- Revoke active sessions and authentication tokens.
- Review recent sign-in activity.
- Verify MFA configuration and recovery methods.

### 7.2 Email Containment

- Quarantine the phishing emails.
- Remove matching messages from affected mailboxes.
- Search for additional messages using sender, subject and URL indicators.

### 7.3 Network Security

- Add the confirmed malicious domain to approved security blocklists.
- Investigate the reported originating IP.
- Review web proxy and firewall logs for additional suspicious connections.

### 7.4 User Awareness

- Notify targeted employees about the phishing campaign.
- Educate employees about suspicious password-reset emails.
- Encourage users to report unexpected account-verification messages.
- Reinforce MFA and secure password practices.

*These are recommended response actions for the scenario. They should not be represented as actions actually performed unless supported by incident-response records.*

---

## 8. Key Learning Outcomes

Through this project, I gained practical understanding of:

1. Identifying phishing emails through header analysis.
2. Understanding SPF, DKIM and DMARC authentication.
3. Detecting sender impersonation and suspicious Reply-To addresses.
4. Extracting and safely documenting suspicious URLs.
5. Understanding social engineering techniques.
6. Using Splunk SPL queries for threat hunting.
7. Investigating email gateway logs.
8. Correlating web proxy events with targeted users.
9. Identifying potential credential compromise.
10. Understanding SOC incident containment and remediation.

---

## 9. Conclusion

This project provided practical exposure to phishing email investigation and SOC operations.

I performed static email forensics, analyzed sender authentication failures, identified suspicious URLs, and used Splunk SIEM queries to investigate email gateway and web proxy activity.

The investigation identified three targeted employees, two delivered messages, one blocked message, and one simulated credential-submission event associated with priya.patel.

This exercise strengthened my understanding of email security, SIEM-based threat hunting, IOC identification, log correlation and incident response procedures.

It also helped me understand how SOC analysts investigate phishing alerts, determine potential user impact and recommend appropriate security measures.

---

## 10. Project Disclaimer

This project is intended for educational and cybersecurity training purposes.

The organization, employee names, email addresses, IP addresses, phishing domain and investigation records are scenario data. The findings should not be interpreted as evidence of a real-world cyberattack.

No unauthorized access, credential collection or interaction with a live malicious website was performed.

---

**Author: Shubham Awati**  
Aspiring SOC Analyst | Cybersecurity Enthusiast
