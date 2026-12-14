# PB-001 — Ransomware Incident Response

## 1. Objective

Define a structured response procedure for detecting, investigating, containing, and recovering from a suspected ransomware incident.

## 2. Trigger conditions

This playbook may be initiated when:
- A security alert indicates suspicious mass file modifications.
- Multiple file operations occur within a short period.
- Endpoint telemetry reveals suspicious file activity.
- An analyst confirms indicators consistent with ransomware behavior.

An alert alone does not prove that ransomware is present.

## 3. Preparation

- Maintain an inventory of critical systems and endpoints.
- Verify that backups exist and are regularly tested.
- Identify critical business services and recovery priorities.
- Ensure endpoint monitoring and centralized logging are operational.
- Define the authorized incident response team.

## 4. Identification

- Review the triggering SIEM alert.
- Identify the affected host and user account.
- Examine related process and file activity.
- Search for additional affected endpoints.
- Review available CTI matches.
- Determine the incident scope and severity.

**Decision gate:** An analyst must validate the evidence before containment.

## 5. Containment

- Obtain analyst approval before isolating the affected host.
- Document the reason and timestamp of the action.
- Identify potentially affected systems.
- Restrict suspicious access where authorized.

The current project implementation simulates host isolation. It does not modify real network configurations.

## 6. Eradication

- Identify the suspicious process or component.
- Determine the likely entry point.
- Remove confirmed malicious components through authorized procedures.
- Address the vulnerability or compromised access that enabled the incident.

## 7. Recovery

- Verify backup integrity before restoration.
- Restore affected systems using approved recovery procedures.
- Validate system functionality.
- Monitor restored endpoints for recurring suspicious activity.

## 8. Lessons learned

- Document the root cause and incident timeline.
- Record affected assets and response actions.
- Evaluate backup and detection effectiveness.
- Recommend improvements to monitoring and security controls.

## 9. Expected evidence

- Original SIEM alert.
- Affected host and user information.
- Relevant event logs.
- CTI enrichment results.
- Analyst approval record.
- Incident timeline and simulated execution results.

## 10. Automation status

The Mini-SOC implementation supports incident creation, playbook assignment, analyst approval checks, and simulated execution of response steps. Real host isolation, malware removal, and system restoration are not performed.