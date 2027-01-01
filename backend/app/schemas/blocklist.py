import uuid

from pydantic import BaseModel, Field, field_validator

from app.services.blocklist_service import DEFAULT_HOURS, MAX_HOURS


class BlocklistSetup(BaseModel):
    interface: str = Field(default="wan", min_length=1, max_length=64)
    target_host_ids: list[uuid.UUID] = Field(default_factory=list, max_length=500)
    target_group_ids: list[uuid.UUID] = Field(default_factory=list, max_length=500)

    @field_validator("interface")
    @classmethod
    def interface_or_role(cls, value):
        from app.services.variables_service import validate_interface_field
        return validate_interface_field(value.strip())


class BlocklistAddress(BaseModel):
    address: str = Field(min_length=1, max_length=64)


class BlocklistEntryCreate(BlocklistAddress):
    reason: str = Field(min_length=1, max_length=255)
    hours: int | None = Field(default=DEFAULT_HOURS, ge=1, le=MAX_HOURS)        # None = until somebody removes it
    acknowledge: bool = False                                                    # the warnings of the check were read

    @field_validator("reason")
    @classmethod
    def not_blank(cls, value):
        if not value.strip():
            raise ValueError("Grund darf nicht leer sein")
        return value.strip()
