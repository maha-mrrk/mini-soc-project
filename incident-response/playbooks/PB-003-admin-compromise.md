# PB-003 — Administrator Account Compromise Response

## 1. Objective

Define a structured response procedure for investigating and responding to suspected compromise or unauthorized use of a privileged account.

## 2. Trigger conditions

This playbook may be initiated when:
- An alert identifies suspicious privileged account activity.
- A privileged account performs an unexpected login.
- A security event indicates an unauthorized privileged group membership modification.
- An account exhibits suspicious authentication patterns followed by privileged operations.

A privileged login or group modification is not automatically proof of compromise. The activity must be validated against authorized administrative operations.

## 3. Preparation

- Maintain an inventory of privileged accounts and groups.
- Identify authorized administrators and their responsibilities.
- Apply least-privilege principles.
- Enable auditing of authentication and account management events.
- Establish procedures for emergency account suspension.
- Maintain secure credential recovery procedures.

## 4. Identification

- Review the triggering SIEM alert.
- Identify the account, source host, and source IP address.
- Examine successful and failed authentication events.
- Investigate privileged group membership changes.
- Correlate events using timestamps and logon identifiers.
- Review account activity and administrative change records.
- Check suspicious IP addresses against CTI sources.
- Determine whether the activity was authorized.

**Decision gate:** Validate the suspected compromise with the security team before disabling accounts or revoking sessions.

## 5. Containment

- Obtain explicit analyst approval before disabling the suspected account.
- Revoke active sessions through authorized identity management procedures when necessary.
- Restrict suspicious access paths.
- Review other privileged accounts for potentially related activity.
- Preserve authentication and account management logs.

The current Mini-SOC implementation simulates account disabling and session revocation. It does not modify real accounts or identity systems.

## 6. Eradication

- Reset compromised credentials through approved procedures.
- Remove unauthorized group memberships.
- Investigate and remove unauthorized persistence mechanisms.
- Review access tokens, sessions, and authentication methods.
- Address the initial compromise vector.
- Verify that privileged access is limited to authorized personnel.

## 7. Recovery

- Restore legitimate administrative access.
- Verify privileged group membership.
- Validate authentication and access controls.
- Monitor privileged account activity closely.
- Confirm that administrative operations are functioning normally.

## 8. Lessons learned

- Document the suspected compromise vector.
- Record affected accounts, systems, and permissions.
- Review privileged access policies.
- Evaluate authentication monitoring and alerting.
- Recommend improvements to access control and account auditing.

## 9. Expected evidence

- Original SIEM alert.
- Windows authentication events (4624 and 4625).
- Special privilege assignment events (4672).
- Account management events (4728, 4732, and 4756).
- Account and group information.
- CTI enrichment results.
- Analyst approval and incident timeline.
- Simulated response execution results.

## 10. Automation status

The Mini-SOC implementation supports incident creation, playbook assignment, analyst approval checks, and simulated execution of response steps. Real account disabling, session revocation, credential resets, and permission modifications are not performed.