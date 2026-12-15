"""Read-only Enterprise ATT&CK subset and local attribution policy."""

from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, Field

ID_PATTERN = r"^T[0-9]{4}(\.[0-9]{3})?$"
TechniqueID = Annotated[str, Field(pattern=ID_PATTERN)]


class Technique(BaseModel):
    id: TechniqueID
    name: str
    version: str
    tactics: list[str]
    url: str


class Catalog(BaseModel):
    domain: str
    version: str
    revision: int
    source: str
    techniques: list[Technique]


CATALOG = Catalog.model_validate_json(
    Path(__file__).with_name("attack_catalog.json").read_bytes()
)
BY_ID = {item.id: item for item in CATALOG.techniques}
RULES = {"TG-AUTH-001": ["T1110"]}
if len(BY_ID) != len(CATALOG.techniques) or any(
    tid not in BY_ID for ids in RULES.values() for tid in ids
):
    raise ValueError("Invalid local ATT&CK catalog or rule mapping")


class Mapping(BaseModel):
    provenance: Literal["traceguard.rule", "wazuh.rule.mitre.id"]
    catalog_version: str = CATALOG.version
    catalog_revision: int = CATALOG.revision
    assessment: Literal["suspected", "unassessed"]
    confirmed_incident: Literal[False] = False
    status: Literal["known", "unknown", "mixed", "missing"]
    known_ids: list[TechniqueID]
    unknown_ids: list[TechniqueID]


def classify(ids, provenance):
    """Preserve source order within each group and never infer confirmation."""
    known, unknown = [], []
    for tid in dict.fromkeys(ids):
        (known if tid in BY_ID else unknown).append(tid)
    if known:
        status = "mixed" if unknown else "known"
    else:
        status = "unknown" if unknown else "missing"
    return Mapping(
        provenance=provenance, assessment="suspected" if known else "unassessed",
        status=status, known_ids=known, unknown_ids=unknown,
    )


def for_rule(rule_id):
    return classify(RULES.get(rule_id, []), "traceguard.rule")
