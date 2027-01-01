import uuid
import uuid as uuid_module  # inside classes with a field `uuid` the module name is shadowed
from typing import Literal

from pydantic import BaseModel, Field, model_validator


class AdoptObjectRequest(BaseModel):
    host_id: uuid.UUID
    # Link to this existing central object instead of creating a new one (services/adopt_link_service.py).
    # Declared before `uuid`: that field's name shadows the module inside the class body.
    link_to: uuid.UUID | None = None
    # Linking an alias whose description and/or categories differ: which side counts.
    description_from: Literal["central", "firewall"] | None = None
    categories_from: Literal["central", "firewall"] | None = None
    uuid: str = Field(min_length=1, max_length=64)  # the object's UUID on the firewall
    # NAT kinds: store the new central object with this interface role instead of the identifier.
    interface_role: str | None = Field(default=None, max_length=40, pattern=r"^IF_[A-Z0-9][A-Z0-9_]{0,36}$")


class AdoptAllRequest(BaseModel):
    host_id: uuid.UUID
    # Link entries that have exactly one exact central twin instead of creating a duplicate.
    link_existing: bool = False


class LinkDiff(BaseModel):
    field: str  # model field ("content", "destination_port", ...) or "variables" (a {{VARIABLE}} has no value on this host)
    central: str
    live: str


class LinkTarget(BaseModel):
    """An existing central object that a live object could be linked to (exact match) or is similar to."""

    id: uuid.UUID
    name: str
    targets: list[str]  # names of the hosts it is deployed to
    diff: list[LinkDiff] = Field(default_factory=list)  # empty for an exact match
    # alias: nothing but these differs, linkable with `description_from` / `categories_from`
    choose: list[Literal["description", "categories"]] = Field(default_factory=list)
    # alias: the categories differ and the firewall has these ones, which OPNexus cannot represent (so it cannot be linked)
    categories_blocked: list[str] = Field(default_factory=list)
    busy: bool = False  # waits for a confirmation: not linkable right now


class UnmanagedObject(BaseModel):
    """An alias / NAT rule found on a host that OPNexus does not manage yet (see object_adopt_service.py)."""

    uuid: str
    title: str
    enabled: bool
    adoptable: bool  # can be adopted on its own right now
    # Adoptable in the same "adopt all" run although not on its own (an alias whose referenced aliases come first).
    bulk_adoptable: bool
    # Codes such as "unsupported_type" or "no_target"; the UI turns them into text.
    reasons: list[str]
    reason_details: dict[str, str] = Field(default_factory=dict)  # code -> extra text (alias names, type, ...)
    # Settings OPNexus does not manage that stay untouched on the firewall (log, pool options, tags, ...).
    kept: list[str] = Field(default_factory=list)
    # Facts for display, depend on the object type.
    info: dict[str, str] = Field(default_factory=dict)
    # Central objects whose content, resolved for this host, equals the live object exactly (first = preferred).
    matches: list[LinkTarget] = Field(default_factory=list)
    # Objects with the same name/description but different content: a hint with the differing fields, never linked.
    similar: list[LinkTarget] = Field(default_factory=list)
    linkable: bool = False  # can be linked to `matches[0]` (or another match) on its own
    interface_roles: list[str] = Field(default_factory=list)  # roles this host has assigned to the object's interface (NAT kinds)
    # What "adopt all" would do: "link" | "new" | "skip" (None only on the adopt-all result).
    bulk_action: str | None = None


class AdoptedObject(BaseModel):
    uuid: str
    title: str
    id: uuid.UUID
    linked: bool = False  # linked to an existing central object instead of newly created


class SkippedObject(BaseModel):
    uuid: str
    title: str
    reasons: list[str]
    reason_details: dict[str, str] = Field(default_factory=dict)


class AdoptAllResult(BaseModel):
    adopted: list[AdoptedObject]
    skipped: list[SkippedObject]


AssistantKind = Literal["category", "alias", "port_forward", "one_to_one", "outbound_nat", "npt", "rule"]


class AssistantItem(UnmanagedObject):
    """One object in the take-over assistant: the candidate of its kind plus the suggestion."""

    choice: Literal["new", "link", "skip"] = "skip"
    link_to: uuid_module.UUID | None = None  # with choice "link"
    # Why the suggestion is "skip" although something could be done: "several_twins" | "similar" | "description_only" | "categories_only" |
    # "description_categories" | "twin_busy" | "needs_reference".
    why: str | None = None


class AssistantSection(BaseModel):
    kind: AssistantKind
    items: list[AssistantItem] = Field(default_factory=list)
    error_code: str | None = None  # this kind could not be read (the others are listed anyway)
    error_params: dict[str, str] = Field(default_factory=dict)


class AssistantOverview(BaseModel):
    host_id: uuid_module.UUID
    host_name: str
    cluster_name: str | None = None
    peers: list[str] = Field(default_factory=list)  # other firewalls of the same cluster
    sections: list[AssistantSection]  # in the order they are taken over


class AssistantChoice(BaseModel):
    kind: AssistantKind
    action: Literal["new", "link"]  # "skip" is simply not sent
    link_to: uuid_module.UUID | None = None
    description_from: Literal["central", "firewall"] | None = None
    categories_from: Literal["central", "firewall"] | None = None
    interface_role: str | None = Field(default=None, max_length=40, pattern=r"^IF_[A-Z0-9][A-Z0-9_]{0,36}$")
    uuid: str = Field(min_length=1, max_length=64)

    @model_validator(mode="after")
    def _link_needs_target(self):
        if (self.action == "link") != (self.link_to is not None):
            raise ValueError("link_to belongs to action link")
        return self


class AssistantApply(BaseModel):
    host_id: uuid_module.UUID
    choices: list[AssistantChoice] = Field(min_length=1, max_length=5000)


class AssistantResult(BaseModel):
    kind: AssistantKind
    uuid: str
    title: str
    outcome: Literal["adopted", "linked", "failed"]
    reasons: list[str] = Field(default_factory=list)  # as for the single take-over
    reason_details: dict[str, str] = Field(default_factory=dict)
    error_code: str | None = None
    error_params: dict[str, str] = Field(default_factory=dict)


class AssistantApplyResult(BaseModel):
    results: list[AssistantResult]
