"""Separate strict contracts for offline fixtures and the isolated manager heartbeat."""

import json
from datetime import UTC, datetime
from hashlib import sha256
from ipaddress import IPv4Address
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, computed_field, field_validator

from . import attack, store
from .ingestion import InvalidSample, unique_keys
from .models import LAB_NETWORKS

SAMPLE = store.DATA / "samples" / "wazuh_alerts_sample.jsonl"
MITRE_SAMPLE = store.DATA / "samples" / "wazuh_mitre_sample.jsonl"


class FixtureModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class MitreTags(FixtureModel):
    id: list[attack.TechniqueID] = Field(default_factory=list, max_length=32)


class Rule(FixtureModel):
    mitre: MitreTags = Field(default_factory=MitreTags)
    id: str = Field(pattern=r"^[1-9][0-9]{0,5}$")
    level: int = Field(ge=0, le=16)
    description: str = Field(pattern=r"^Training [a-z ]{1,80}$")
    firedtimes: int = Field(ge=1, le=2147483647)
    groups: list[Literal["traceguard_lab"]] = Field(min_length=1, max_length=1)


class Agent(FixtureModel):
    id: str = Field(pattern=r"^[0-9]{3,8}$")
    name: str = Field(pattern=r"^lab-[a-z0-9-]{1,32}$")
    ip: str

    @field_validator("ip")
    @classmethod
    def sample_ip(cls, value):
        address = IPv4Address(value)
        if not any(address in network for network in LAB_NETWORKS):
            raise ValueError("use a documentation address")
        return str(address)


class Manager(FixtureModel):
    name: str = Field(pattern=r"^lab-[a-z0-9-]{1,32}$")


class Decoder(FixtureModel):
    name: Literal["json"]


class WazuhRecord(FixtureModel):
    id: str = Field(pattern=r"^[0-9]{1,20}\.[0-9]{1,20}$")
    timestamp: str = Field(pattern=(
        r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
        r"(\.[0-9]{1,6})?(Z|[+-]([01][0-9]|2[0-3]):?[0-5][0-9])$"
    ))
    rule: Rule
    agent: Agent
    manager: Manager
    decoder: Decoder
    location: Literal["lab-training"]


CAPTURE = "traceguard-manager/alerts.json"
LAB = "lab-tg-manager"


class LocalAgent(FixtureModel):
    id: Literal["000"]
    name: Literal["lab-tg-manager"]


class Heartbeat(FixtureModel):
    traceguard_probe: Literal["heartbeat"]
    traceguard_run: str = Field(pattern="^[a-f0-9]{32}$")


class LocalRule(FixtureModel):
    id: Literal["100150"]
    level: Literal[3]
    description: Literal["Training heartbeat accepted"]
    firedtimes: int = Field(ge=1, le=2147483647)
    groups: list[Literal["traceguard_lab"]] = Field(min_length=1, max_length=1)
    mail: Literal[False] = False


class LocalRecord(WazuhRecord):
    agent: LocalAgent
    rule: LocalRule
    data: Heartbeat
    full_log: str
    location: Literal["/var/ossec/logs/traceguard.json"]


class ImportedAlert(BaseModel):
    @computed_field
    @property
    def origin(self) -> str:
        return "manager-test" if self.source_file == CAPTURE else "offline"

    source: Literal["wazuh"] = "wazuh"
    mitre: attack.Mapping
    alert_id: str
    rule_id: str
    severity: int
    timestamp: datetime
    original_timestamp: str
    agent: Agent | LocalAgent
    manager: str
    description: str
    firedtimes: int
    groups: list[str]
    decoder: str
    location: str
    source_file: str
    source_line: int
    evidence_sha256: str


class ImportSummary(BaseModel):
    source: Literal["wazuh"] = "wazuh"
    processed: int
    inserted: int
    duplicates: int


def normalize(raw, line, *, source_file=None):
    try:
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_keys)
        record = WazuhRecord.model_validate(obj)
        timestamp = datetime.fromisoformat(record.timestamp).astimezone(UTC)
    except ValidationError as exc:
        error = exc.errors(include_input=False)[0]
        reason = "missing required field" if error["type"] == "missing" else "invalid Wazuh field"
        if error["loc"][:2] == ("rule", "mitre"):
            reason = "invalid rule.mitre.id list or technique identifier"
        raise InvalidSample(line, reason) from None
    except (ValueError, OverflowError, RecursionError):
        raise InvalidSample(line, "invalid JSON or timestamp") from None

    return imported(record, raw, timestamp, line, source_file or SAMPLE.name, record.rule.mitre.id)


def imported(record, raw, timestamp, line, source_file, techniques):
    return ImportedAlert(
        mitre=attack.classify(techniques, "wazuh.rule.mitre.id"),
        alert_id=record.id, manager=record.manager.name, timestamp=timestamp,
        original_timestamp=record.timestamp, rule_id=record.rule.id,
        severity=record.rule.level, description=record.rule.description,
        firedtimes=record.rule.firedtimes, groups=record.rule.groups,
        agent=record.agent, decoder=record.decoder.name, location=record.location,
        source_file=source_file, source_line=line,
        evidence_sha256=sha256(raw.rstrip(b"\r\n")).hexdigest(),
    )


def manager_record(raw, line, run_id=None):
    """Accept only the fixed manager-side JSON probe. No arbitrary input route."""
    if not 0 < len(raw) <= 4096 or not 1 <= line <= 100000:
        raise ValueError("Invalid probe bounds")
    obj = json.loads(raw.decode("utf8"), object_pairs_hook=unique_keys)
    record = LocalRecord.model_validate(obj)
    if (record.manager.name != LAB or (run_id is not None and record.data.traceguard_run != run_id)
            or json.loads(record.full_log, object_pairs_hook=unique_keys) != record.data.model_dump()):
        raise ValueError("Unrelated telemetry")
    timestamp = datetime.fromisoformat(record.timestamp).astimezone(UTC)
    return imported(record, raw, timestamp, line, CAPTURE, [])


def capture(db, raw, line, run_id):
    alert = manager_record(raw, line, run_id)
    key = (alert.manager, alert.alert_id)
    if store.insert_wazuh(db, alert):
        db.execute("INSERT INTO wazuh_probe VALUES (?, ?, ?, ?)", (*key, raw, run_id))
        return True
    old = db.execute("SELECT payload FROM wazuh_probe WHERE manager=? AND alert_id=?", key).fetchone()
    if not old or manager_record(old[0], line, run_id) != alert:
        raise store.AlertConflict("Mismatched probe")
    return False


def ingest_sample(*, tagged=False):
    sample = MITRE_SAMPLE if tagged else SAMPLE
    if sample.resolve() != sample or not sample.is_file():
        raise InvalidSample(1, "expected a local sample")
    processed = inserted = 0
    with sample.open("rb") as source, store.connect() as db:
        db.execute("BEGIN IMMEDIATE")
        while raw := source.readline(4097):
            processed += 1
            if processed > 1000 or len(raw) > 4096:
                raise InvalidSample(processed, "sample size limit exceeded")
            alert = normalize(raw, processed, source_file=sample.name)
            try:
                if store.insert_wazuh(db, alert):
                    inserted += 1
            except store.AlertConflict:
                raise InvalidSample(processed, "conflicting Wazuh alert identity") from None
        if not processed:
            raise InvalidSample(1, "empty sample")
    return ImportSummary(processed=processed, inserted=inserted, duplicates=processed - inserted)
