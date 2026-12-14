
import json
import subprocess


class WindowsEventCollector:

    SECURITY_EVENT_IDS = [4624, 4625, 4672, 4688, 4728, 4732, 4756]

    def collect(self, limit: int = 100) -> list[dict]:
        event_ids = ",".join(map(str, self.SECURITY_EVENT_IDS))

        script = f"""
        [Console]::OutputEncoding = [System.Text.Encoding]::UTF8

        Get-WinEvent -FilterHashtable @{{LogName='Security'; Id={event_ids}}} `
            -MaxEvents {limit} -ErrorAction Stop |
        ForEach-Object {{
            [xml]$xml = $_.ToXml()
            $fields = @{{}}

            foreach ($item in $xml.Event.EventData.Data) {{
                $fields[[string]$item.Name] = [string]$item.'#text'
            }}

            [PSCustomObject]@{{
                EventId = $_.Id
                TimeCreated = $_.TimeCreated.ToUniversalTime().ToString('o')
                MachineName = $_.MachineName
                EventData = $fields
            }}
        }} | ConvertTo-Json -Depth 8
        """

        command = [
            "powershell",
            "-NoProfile",
            "-Command",
            script
        ]

        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30
        )

        if result.returncode != 0:
            raise RuntimeError(result.stderr.strip())

        if not result.stdout.strip():
            return []

        data = json.loads(result.stdout)

        return data if isinstance(data, list) else [data]


if __name__ == "__main__":
    collector = WindowsEventCollector()

    try:
        events = collector.collect(limit=20)

        print(f"Events collected: {len(events)}")

        for event in events[:3]:
            print(json.dumps(event, indent=4, ensure_ascii=False))

    except Exception as error:
        print(f"Collection error: {error}")
