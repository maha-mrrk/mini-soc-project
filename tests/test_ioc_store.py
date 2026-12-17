
from mini_soc.threat_intel.ioc_store import IOCStore


def test_ioc_store():

    store = IOCStore()

    count = store.load_from_file("data/ioc/sample_iocs.json")

    assert count == 3
    print("PASS | Three IoCs loaded")

    ip_ioc = store.find("ip", "185.220.101.1")

    assert ip_ioc is not None
    assert ip_ioc.id == "IOC-001"
    print("PASS | IP indicator found")

    domain_ioc = store.find("domain", "malicious-example.test")

    assert domain_ioc is not None
    assert domain_ioc.confidence == 95
    print("PASS | Domain indicator found")

    missing_ioc = store.find("ip", "8.8.8.8")

    assert missing_ioc is None
    print("PASS | Unknown indicator correctly returns None")


if __name__ == "__main__":
    test_ioc_store()
