class PrivilegedGroupDetector:

    RULE_ID = "SOC-005"

    GROUP_MEMBERSHIP_EVENTS = {"4728", "4732", "4756"}

    PRIVILEGED_GROUPS = {
        "administrators",
        "domain admins",
        "enterprise admins",
        "schema admins",
        "backup operators",
        "server operators",
        "account operators",
        "dnsadmins",
        "administrateurs",
        "administrateurs du domaine",
    }

    def detect(self, events: list) -> list[dict]:
        alerts = []

        for event in events:
            if event.event_id not in self.GROUP_MEMBERSHIP_EVENTS:
                continue

            raw = event.raw_data or {}
            eventdata = (
                raw.get("data", {})
                   .get("win", {})
                   .get("eventdata", {})
            )

            # Support both Wazuh nested data and flat events
            group_name = (
                eventdata.get("targetUserName")
                or raw.get("TargetUserName")
                or raw.get("GroupName")
                or ""
            ).strip()

            member = (
                eventdata.get("memberName")
                or raw.get("MemberName")
                or eventdata.get("memberSid")
                or raw.get("MemberSid")
                or "Unknown"
            )

            actor = (
                eventdata.get("subjectUserName")
                or raw.get("SubjectUserName")
                or event.username
                or "Unknown"
            )

            if group_name.casefold() not in self.PRIVILEGED_GROUPS:
                continue

            alerts.append({
                "rule_id": self.RULE_ID,
                "title": "Privileged group membership modification",
                "severity": "high",
                "mitre_attack": "T1098",
                "host": event.host,
                "actor": actor,
                "added_member": member,
                "target_group": group_name,
                "event_id": event.event_id,
                "description": (
                    f"{actor} added {member} to privileged group "
                    f"{group_name}."
                )
            })

        return alerts