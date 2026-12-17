
from mini_soc.models.alert import SecurityAlert


def test_alert_standardization():
    detector_output = {
        "rule_id": "SOC-004",
        "title": "Possible password spraying attack",
        "severity": "high",
        "mitre_attack": "T1110.003",
        "source_ip": "192.168.1.100",
        "targeted_accounts": ["user1", "user2", "user3"],
        "distinct_accounts": 3,
        "failed_attempts": 5,
        "description": "Possible password spraying detected.",
    }

    alert = SecurityAlert.from_dict(detector_output)
    result = alert.to_dict()

    assert alert.rule_id == "SOC-004"
    assert alert.severity == "high"
    assert alert.mitre_attack == "T1110.003"
    assert alert.alert_id is not None
    assert alert.timestamp is not None

    assert result["evidence"]["source_ip"] == "192.168.1.100"
    assert result["evidence"]["failed_attempts"] == 5

    assert "source_ip" not in result
    assert "failed_attempts" not in result

    print("PASS | Alert standardization")
    print("PASS | Unique alert ID")
    print("PASS | Timestamp generated")
    print("PASS | Detector evidence preserved")
    print("PASS | Standardized output structure")



def test_cti_enrichment():

    alert = SecurityAlert.from_dict({
        "rule_id": "SOC-001",
        "title": "Possible brute-force attack",
        "severity": "high",
        "description": "Multiple failed login attempts.",
        "source_ip": "185.220.101.1",
    })

    matches = [
        {
            "ioc_id": "IOC-001",
            "ioc_type": "ip",
            "ioc_value": "185.220.101.1",
            "matched_field": "source_ip",
            "source": "local_test_feed",
            "threat_type": "suspicious_ip",
            "confidence": 85,
            "description": "Known suspicious IP used for testing."
        }
    ]

    alert.enrich_with_cti(matches)

    result = alert.to_dict()

    assert len(result["cti_matches"]) == 1
    assert result["cti_matches"][0]["ioc_id"] == "IOC-001"
    assert result["evidence"]["source_ip"] == "185.220.101.1"

    print("PASS | CTI match added to alert")
    print("PASS | IOC information preserved")
    print("PASS | Original evidence preserved")

if __name__ == "__main__":	
    test_alert_standardization()
    test_cti_enrichment()
