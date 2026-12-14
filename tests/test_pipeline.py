from mini_soc.pipeline import MiniSOCPipeline


class FakeDetectionEngine:

    def analyze(self, events):
        return [
            {
                "alert_id": "ALERT-001",
                "rule_id": "SOC-003",
                "title": "Suspicious PowerShell execution",
                "severity": "high",
                "description": "Suspicious command detected.",
                "host": "WORKSTATION-01",
                "mitre_attack": "T1059.001",
                "evidence": {
                    "source_ip": "185.220.101.1"
                },
                "cti_matches": [],
            },
            {
                "alert_id": "ALERT-002",
                "rule_id": "SOC-001",
                "title": "Possible brute-force attack",
                "severity": "high",
                "description": "Multiple failed logins.",
                "evidence": {},
                "cti_matches": [],
            },
        ]


def test_pipeline_integration():
    pipeline = MiniSOCPipeline(
        detection_engine=FakeDetectionEngine()
    )

    events = [{"event_type": "authentication"}]
    result = pipeline.process_events(events)

    assert result["events_analyzed"] == 1
    assert result["alerts_generated"] == 2
    assert result["incidents_created"] == 1

    incident = result["incidents"][0]

    assert incident["alert_id"] == "ALERT-001"
    assert incident["playbook_id"] == "PB-002"
    assert len(incident["steps"]) == 6

    assert result["alerts"][0]["evidence"]["source_ip"] == "185.220.101.1"

    print("PASS | Detection and response engines integrated")
    print("PASS | Alerts forwarded to incident response")
    print("PASS | Correct playbook assigned")
    print("PASS | Incident steps generated")
    print("PASS | Non-escalated alert remains an alert")


if __name__ == "__main__":
    test_pipeline_integration()