
import json
from pathlib import Path

from mini_soc.threat_intel.ioc import IOC


class IOCStore:

    def __init__(self):
        self.iocs: list[IOC] = []

    def load_from_file(self, file_path: str) -> int:
        path = Path(file_path)

        with path.open("r", encoding="utf-8") as file:
            data = json.load(file)

        self.iocs = [IOC.from_dict(item) for item in data]

        return len(self.iocs)

    def get_all(self) -> list[IOC]:
        return self.iocs

    def find(self, ioc_type: str, value: str) -> IOC | None:
        for ioc in self.iocs:
            if (
                ioc.type.lower() == ioc_type.lower()
                and ioc.value.lower() == value.lower()
            ):
                return ioc

        return None
