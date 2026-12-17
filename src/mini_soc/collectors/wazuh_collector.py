
import json
import ssl
from pathlib import Path
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError

from mini_soc.normalizers.wazuh_normalizer import WazuhEventNormalizer


class WazuhCollector:

    def __init__(self, config_path="config/wazuh.json"):
        self.config = json.loads(
            Path(config_path).read_text(encoding="utf-8")
        )
        self.normalizer = WazuhEventNormalizer()
        self.seen_ids = set()

    def fetch_alerts(self, size=100):
        url = self.config["url"].rstrip("/")
        agent_id = self.config["agent_id"]

        query = {
            "size": size,
            "sort": [{"timestamp": {"order": "desc"}}],
            "query": {
                "bool": {
                    "filter": [
                        {"term": {"agent.id": agent_id}}
                    ]
                }
            }
        }

        request = Request(
            f"{url}/wazuh-alerts-*/_search",
            data=json.dumps(query).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )

        credentials = (
            f'{self.config["username"]}:'
            f'{self.config["password"]}'
        )
        import base64
        encoded = base64.b64encode(credentials.encode()).decode()
        request.add_header("Authorization", f"Basic {encoded}")

        context = None
        if not self.config.get("verify_ssl", True):
            context = ssl._create_unverified_context()

        try:
            with urlopen(request, context=context, timeout=15) as response:
                result = json.loads(response.read().decode("utf-8"))
        except (HTTPError, URLError, TimeoutError) as exc:
            raise RuntimeError(f"Wazuh Indexer connection failed: {exc}") from exc

        return [
    		{**hit["_source"], "_id": hit["_id"]}
    		for hit in result.get("hits", {}).get("hits", [])
	]

    def collect(self, size=100):
        alerts = self.fetch_alerts(size=size)
        new_alerts = []

        for alert in alerts:
            alert_id = alert.get("id") or alert.get("_id")

            if not alert_id:
                continue

            if alert_id in self.seen_ids:
                continue

            self.seen_ids.add(alert_id)
            new_alerts.append(alert)

        return self.normalizer.normalize_many(new_alerts)
