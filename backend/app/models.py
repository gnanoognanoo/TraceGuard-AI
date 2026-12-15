"""Typed records shared by the importer and HTTP responses."""

from datetime import UTC
from ipaddress import IPv4Address, IPv4Network
from typing import Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, computed_field, field_validator

from . import attack

SAMPLE_NAME = "windows_auth_sample.jsonl"
LAB_NETWORKS = (IPv4Network("192.0.2.0/24"), IPv4Network("198.51.100.0/24"))


class Event(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(pattern=r"^demo-[0-9]{3,10}$")
    timestamp: AwareDatetime
    windows_event_id: Literal[4624, 4625]
    account: str = Field(pattern=r"^lab-[a-z0-9-]{1,32}$")
    source_ip: IPv4Address

    @field_validator("windows_event_id", mode="before")
    @classmethod
    def require_integer(cls, value):
        if type(value) is not int:
            raise ValueError("expected an integer")
        return value

    @field_validator("timestamp", "source_ip", mode="before")
    @classmethod
    def require_text(cls, value):
        if not isinstance(value, str):
            raise ValueError("expected text")
        return value

    @field_validator("timestamp", mode="before")
    @classmethod
    def require_iso_date(cls, value):
        if not isinstance(value, str) or "T" not in value:
            raise ValueError("expected an ISO timestamp with offset")
        return value

    @field_validator("timestamp")
    @classmethod
    def normalize(cls, value):
        try:
            return value.astimezone(UTC)
        except OverflowError as exc:
            raise ValueError("UTC timestamp out of range") from exc

    @field_validator("source_ip")
    @classmethod
    def documentation_address(cls, value):
        if not any(value in network for network in LAB_NETWORKS):
            raise ValueError("expected a sample network address")
        return value


class StoredEvent(Event):
    source_file: str
    source_line: int


class Alert(BaseModel):
    source: Literal["traceguard"] = "traceguard"
    alert_id: str
    rule_id: str
    name: str
    account: str
    source_ip: IPv4Address
    first_seen: AwareDatetime
    last_seen: AwareDatetime
    explanation: str
    event_ids: list[str]
    context: dict | None = None

    @computed_field
    @property
    def mitre(self) -> attack.Mapping:
        return attack.for_rule(self.rule_id)


class Summary(BaseModel):
    processed: int
    inserted: int
    duplicates: int
    alerts_created: int
