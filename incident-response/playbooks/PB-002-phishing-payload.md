# PB-002 — Phishing with Payload Executio**n Response**

## 1. Objective

Define a structured response procedure for investigating phishing incidents involving suspicious payload execution on an endpoint.

## 2. Trigger conditions

This playbook may be initiated when:

- An endpoint generates an alert for suspicious PowerShell execution.
- A suspicious process is associated with a downloaded or received file.
- Email security logs indicate a potentially malicious attachment or link.
- Endpoint telemetry reveals suspicious execution following a suspected phishing interaction.

Suspicious PowerShell activity alone does not establish that phishing occurred. The analyst must investigate the execution context and available email evidence.

## 3. Preparation

- Maintain email security and endpoint monitoring.
- Ensure centralized collection of email and endpoint logs.
- Maintain an inventory of user accounts and endpoints.
- Define procedures for reporting suspicious emails.
- Ensure incident response personnel can access relevant evidence.

## 4. Identification

- Review the triggering SIEM alert.
- Identify the affected user and endpoint.
- Examine process creation events and command-line arguments.
- Investigate suspicious parent-child process relationships.
- Review available email logs, attachments, URLs, and timestamps.
- Check relevant IP addresses, domains, and file hashes against CTI sources.
- Determine whether the payload was executed and identify the potential impact.

**Decision gate:** Confirm the phishing hypothesis and execution evidence before containment.

## 5. Containment

- Obtain analyst approval before isolating the affected endpoint.
- Identify other users who may have received the same message.
- Request blocking of confirmed malicious email senders, URLs, or attachments through authorized procedures.
- Consider restricting affected accounts if credential exposure is suspected.
- Preserve relevant evidence before remediation.

The current Mini-SOC implementation simulates containment actions and does not modify real endpoint or email configurations.

## 6. Eradication

- Identify and remove confirmed malicious payloads through authorized procedures.
- Investigate persistence mechanisms and suspicious scheduled tasks.
- Review potentially compromised credentials.
- Remove malicious email messages from affected mailboxes where authorized.
- Address the initial infection vector.

## 7. Recovery

- Restore the endpoint from a trusted state if necessary.
- Reset compromised credentials when justified.
- Validate endpoint security controls.
- Monitor the affected user and endpoint for recurring suspicious activity.
- Confirm that normal business operations have resumed.

## 8. Lessons learned

- Document the phishing delivery method.
- Record affected users and endpoints.
- Evaluate email filtering and endpoint detection effectiveness.
- Identify gaps in security awareness.
- Recommend improvements to email security and monitoring.

## 9. Expected evidence

- Original SIEM alert.
- Windows process creation events.
- Relevant command-line arguments.
- Email security logs, if available.
- File hashes, domains, and IP addresses.
- CTI enrichment results.
- Analyst approval and incident timeline.
- Simulated response execution results.

## 10. Automation status

The Mini-SOC implementation supports alert classification, incident creation, playbook assignment, analyst approval checks, and simulated execution of response steps. Real endpoint isolation, payload removal, email deletion, and credential resets are not performed.
