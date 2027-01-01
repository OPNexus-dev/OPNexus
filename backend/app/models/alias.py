import uuid
from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, String, Text, false
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base
from app.models.alias_target import alias_targets
from app.models.category import alias_categories
from app.models.policy import alias_groups


class FirewallAlias(Base):
    """A centrally-authored alias (object), pushed to hosts the same way
    FirewallRule is — see services/alias_deploy_service.py. Editing an
    alias's content changes what every rule referencing it enforces on
    every host it reaches, so it goes through the same
    draft/preview/push/confirm/auto-rollback safety net as rules, not an
    immediate write.
    """

    __tablename__ = "firewall_aliases"

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(64))
    # OPNsense alias types this app manages centrally — the common,
    # user-editable ones. "internal" (auto-generated __if_network) and
    # "external" (built-ins like bogons/sshlockout) aren't created here.
    type: Mapped[str] = mapped_column(String(32))
    # Newline-separated entries, matching OPNsense's own wire format for
    # this field (verified live via GET .../alias/searchItem).
    content: Mapped[str] = mapped_column(Text, default="")
    # 1.48 N1. ``proto`` = the address families of a GeoIP alias ("IPv4,IPv6"; ASN aliases: the same, or empty for no setting), ``update_days`` = how often the firewall
    # fetches a URL table again (days, may be a fraction). Empty/None for every other type: nothing is sent to the firewall.
    proto: Mapped[str] = mapped_column(String(16), default="", server_default="")
    update_days: Mapped[float | None] = mapped_column(Float, nullable=True)
    description: Mapped[str] = mapped_column(String(255), default="")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    # Categories (1.47, B-1b): see FirewallRule.categories_managed.
    categories_managed: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )
    policy_hierarchy_group_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("policy_hierarchy_groups.id", ondelete="SET NULL"), nullable=True
    )

    @property
    def searchable_content(self) -> str:
        """What the search may match (and rank by): nothing for the URL types, their addresses may carry a token."""
        return "" if self.type in ("url", "urltable") else self.content

    targets: Mapped[list["OpnsenseHost"]] = relationship("OpnsenseHost", secondary=alias_targets)
    groups: Mapped[list["DeviceGroup"]] = relationship("DeviceGroup", secondary=alias_groups)
    categories: Mapped[list["FirewallCategory"]] = relationship("FirewallCategory", secondary=alias_categories, lazy="selectin", order_by="FirewallCategory.name")
    deployments: Mapped[list["AliasDeployment"]] = relationship(
        "AliasDeployment", back_populates="alias", cascade="all, delete-orphan"
    )
