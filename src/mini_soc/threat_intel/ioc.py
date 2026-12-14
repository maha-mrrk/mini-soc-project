
from dataclasses import dataclass


@dataclass
class IOC:
    id: str
    type: str
    value: str
    source: str
    threat_type: str
    confidence: int
    description: str

    @classmethod
    def from_dict(cls, data: dict) -> "IOC":
        return cls(
            id=data["id"],
            type=data["type"],
            value=data["value"],
            source=data["source"],
            threat_type=data["threat_type"],
            confidence=data["confidence"],
            description=data["description"],
        )
