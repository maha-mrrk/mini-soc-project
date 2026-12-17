
from mini_soc.collectors.wazuh_collector import WazuhCollector
from mini_soc.pipeline import MiniSOCPipeline


def main():
    collector = WazuhCollector()
    events = collector.collect(size=100)

    print(f"\nWazuh events collected: {len(events)}")

    for event in events[:5]:
        print(
            event.timestamp,
            event.event_id,
            event.username,
            event.host,
            event.source_ip,
        )

    if not events:
        print("No new events found.")
        return

    pipeline = MiniSOCPipeline()
    result = pipeline.process_events(events)

    print("\nMini-SOC results:")
    print(f"Events analyzed: {result['events_analyzed']}")
    print(f"Alerts generated: {result['alerts_generated']}")
    print(f"Incidents created: {result['incidents_created']}")

    for alert in result["alerts"]:
        print("\nALERT:", alert)


if __name__ == "__main__":
    main()
