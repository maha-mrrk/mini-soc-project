
import json

from mini_soc.collectors.windows_collector import WindowsEventCollector
from mini_soc.normalizers.windows_normalizer import WindowsEventNormalizer


collector = WindowsEventCollector()
normalizer = WindowsEventNormalizer()

try:
    raw_events = collector.collect(limit=20)
    normalized_events = normalizer.normalize_many(raw_events)

    print(f"Raw events: {len(raw_events)}")
    print(f"Normalized events: {len(normalized_events)}")

    for event in normalized_events[:3]:
        print(json.dumps(
            event.to_dict(),
            indent=4,
            ensure_ascii=False
        ))

except Exception as error:
    print(f"Pipeline error: {error}")
