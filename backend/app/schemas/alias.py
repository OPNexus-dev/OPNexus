import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.schemas import _checks
from app.schemas.rule import DeployApproval, DeploymentResult  # generic, reused as-is

# The OPNsense alias types this app manages centrally — content is a plain
# newline-separated list for all of these (verified against OPNsense's own
# alias model). "url" / "urltable" hold one web address per line (the firewall
# fetches them), "geoip" one country code per line (1.48, N1). Deliberately
# excludes: "internal" (auto-generated __if_network, not user-creatable),
# "external" (built-ins like bogons/sshlockout), and "urljson" /
# "dynipv6host" / "authgroup" (need settings OPNexus has no form for).
AliasType = Literal["host", "network", "port", "networkgroup", "mac", "asn", "geoip", "url", "urltable"]
URL_TYPES = frozenset({"url", "urltable"})
PROTOCOLS = ("IPv4", "IPv6")


class AliasCreate(BaseModel):
    # the length is part of the pattern: a name that is too long gets the same named sentence (ALIAS_NAME_INVALID) as a bad character, not a bare "too long"
    name: str = Field(min_length=1, max_length=256, pattern=_checks.ALIAS_NAME_PATTERN)
    type: AliasType = "host"
    # One entry per line — IPs/hostnames (host), CIDRs (network), or
    # numbers/ranges (port). Not validated further here: OPNsense is the
    # authority on what's a legal entry for a given type, and rejects an
    # invalid one at push time (surfaced as a per-host deploy error, same
    # as an unknown interface today).
    content: str = Field(default="", max_length=8000)
    # GeoIP: the address families (none named = both). ASN: the same, but none named = no setting (nothing is sent). URL table only: fetch interval in days (none = 1).
    proto: list[Literal["IPv4", "IPv6"]] | None = None
    update_days: float | None = Field(default=None, ge=0.04, le=365)      # 0.04 days is about an hour
    description: str = Field(default="", max_length=255)
    enabled: bool = True
    target_host_ids: list[uuid.UUID] = Field(default_factory=list)
    target_group_ids: list[uuid.UUID] = Field(default_factory=list)
    policy_hierarchy_group_id: uuid.UUID | None = None
    # Categories (1.47, B-1b): None = not managed by OPNexus, a list (also empty) = managed. See RuleCreate.category_ids.
    category_ids: list[uuid.UUID] | None = Field(default=None, max_length=100)

    @field_validator("name")
    @classmethod
    def clean_name(cls, value):
        if not value.strip():
            raise ValueError("Name darf nicht leer sein")
        return value.strip()

    @field_validator("content")
    @classmethod
    def clean_content(cls, value, info):
        lines = [line.strip() for line in value.splitlines() if line.strip()]
        kind = info.data.get("type")
        if kind == "geoip":
            lines = list(dict.fromkeys(line.upper() for line in lines))
        for number, line in enumerate(lines, start=1):          # RV9 B1: only the types that can be checked cheaply (host, network, port)
            if _checks.alias_line_ok(kind, line) is False:
                prefix = _checks.host_prefix(kind, line)
                if prefix and prefix[1]:
                    raise ValueError(f"Inhalt, Zeile {number} ({line[:60]}): Ein Host-Alias nimmt keine Präfixlänge. Die Adresse ohne /{prefix[0]} eintragen oder den Typ Netzwerk verwenden")
                if prefix:
                    raise ValueError(f"Inhalt, Zeile {number} ({line[:60]}): Ein Host-Alias nimmt keine Netze. Den Typ Netzwerk verwenden")
                if kind == "port":
                    raise ValueError(f"Inhalt, Zeile {number} ({line[:60]}): Kein gültiger Port-Eintrag (Portnummer 1-65535, Bereich wie 8000-8100 oder Alias-Name)")
                raise ValueError(f"Inhalt, Zeile {number} ({line[:60]}): Kein gültiger Eintrag (IP-Adresse, Netz wie 192.0.2.0/24 oder Hostname)")
            # the address itself is never part of the message: it may carry a token
            if kind in URL_TYPES and not _checks.is_web_address(line):
                raise ValueError(f"Inhalt, Zeile {number}: Keine gültige Adresse (http:// oder https://, ohne Leerzeichen)")
            if kind == "geoip" and not _checks.is_country_code(line):
                raise ValueError(f"Inhalt, Zeile {number} ({line[:60]}): Kein Ländercode aus zwei Buchstaben")
        return "\n".join(lines)

    @model_validator(mode="after")
    def settings_of_the_type(self):
        """Each type keeps only its own settings; a type with an outside source needs at least one line."""
        if self.type in URL_TYPES | {"geoip"} and not self.content:
            raise ValueError("Inhalt: Mindestens eine Zeile ist nötig")
        if self.type == "geoip":
            self.proto = [p for p in PROTOCOLS if p in (self.proto or PROTOCOLS)]
        elif self.type == "asn":
            self.proto = [p for p in PROTOCOLS if p in (self.proto or [])] or None
        else:
            self.proto = None
        self.update_days = (self.update_days or 1.0) if self.type == "urltable" else None
        return self


class AliasRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    type: str
    content: str                                   # addresses with a token are masked (services/alias_secrets.py)
    proto: list[str] | None = None
    update_days: float | None = None
    description: str
    enabled: bool
    created_at: datetime
    updated_at: datetime
    target_host_ids: list[uuid.UUID]
    target_group_ids: list[uuid.UUID] = Field(default_factory=list)
    policy_hierarchy_group_id: uuid.UUID | None = None
    effective_host_ids: list[uuid.UUID] = Field(default_factory=list)
    categories_managed: bool = False
    category_ids: list[uuid.UUID] = Field(default_factory=list)
    workflow_state: Literal["attention", "pending", "cleanup", "unassigned", "disabled", "draft", "synced"]
    workflow_counts: dict[str, int]
    deployments: list[DeploymentResult]


class AliasEdit(AliasCreate):
    expected_updated_at: datetime


__all__ = ["AliasCreate", "AliasRead", "AliasEdit", "DeployApproval", "DeploymentResult"]
