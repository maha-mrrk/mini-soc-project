
from mini_soc.models.event import SecurityEvent
from mini_soc.detection.powershell_detector import PowerShellDetector


def create_event(process_name, command_line):
    return SecurityEvent(
        timestamp="2026-12-14T10:00:00+00:00",
        event_type="process_creation",
        source="windows_security",
        host="LAB-PC",
        username="admin",
        process_name=process_name,
        command_line=command_line,
        event_id="4688"
    )


scenarios = [
    (
        "Encoded PowerShell command",
        create_event(
            "powershell.exe",
            "powershell.exe -EncodedCommand QUJDREVGRw=="
        ),
        1
    ),
    (
        "PowerShell download command",
        create_event(
            "powershell.exe",
            "powershell.exe DownloadString"
        ),
        1
    ),
    (
        "Normal PowerShell command",
        create_event(
            "powershell.exe",
            "powershell.exe Get-Process"
        ),
        0
    ),
    (
        "Suspicious string in another process",
        create_event(
            "notepad.exe",
            "notepad.exe -EncodedCommand test"
        ),
        0
    )
]

detector = PowerShellDetector()

for name, event, expected in scenarios:
    alerts = detector.detect([event])

    result = "PASS" if len(alerts) == expected else "FAIL"

    print(
        f"{result} | {name} | "
        f"Expected: {expected} | Actual: {len(alerts)}"
    )

    for alert in alerts:
        print(alert)
