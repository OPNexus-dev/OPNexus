"""Emergency recovery: switch off two-factor sign-in for one account.

For the case where the only admin lost both their authenticator and their
recovery codes (no other admin can use the UI reset). Needs shell access to the
server, which is the trust boundary for this tool anyway:

    docker compose exec backend python -m app.reset_2fa <username> [--lift-requirement]

``--lift-requirement`` also switches off the mandatory second factor for the whole installation (Settings > Sign-in): the way out
when nobody can set one up again (wrong server clock, TOTP secrets not writable).
"""
import asyncio
import sys

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app import runtime_settings
from app.config import settings
from app.database import SessionLocal
from app.models.runtime_setting import RuntimeSetting
from app.models.user import AdminUser
from app.services import approval_service, audit_service, totp_service

LIFT = "--lift-requirement"


async def lift_requirement(db: AsyncSession) -> None:
    """Removes the stored setting and records that. Committed on its own, so it stands even if the reset of the account fails."""
    result = await db.execute(delete(RuntimeSetting).where(RuntimeSetting.key == "require_second_factor"))
    if result.rowcount:
        event = audit_service.make_event(
            kind="settings", action="system_settings", status="accepted", entity_id="system", message="Betriebseinstellungen geändert",
            details={"changes": {"require_second_factor": {"old": True, "new": settings.require_second_factor}},
                     "command": f"python -m app.reset_2fa {LIFT}"})
        event.actor = "cli"
        db.add(event)
    await db.commit()


async def main(username: str, lift: bool = False) -> int:
    async with SessionLocal() as db:
        user = (await db.execute(select(AdminUser).where(AdminUser.username == username))).scalar_one_or_none()
        if user is None:
            print(f"No such user: {username}")
            return 1
        if lift:
            await lift_requirement(db)
            print(f"Mandatory two-factor sign-in is switched off for this installation (running servers follow within {runtime_settings.REFRESH_SECONDS} seconds).")
        totp_service.delete_secrets(user.id)
        user.totp_enabled = False
        user.totp_recovery_hashes = None
        user.totp_last_step = 0
        await approval_service.withdraw_for_account(db, user.id, "account_reset")
        await db.commit()
        await runtime_settings.refresh(db)
    print(f"Two-factor sign-in disabled for {username}.")
    if runtime_settings.value("require_second_factor") and user.auth_source == "local":
        print("Two-factor sign-in is mandatory on this installation: the account has to set it up again at its next sign-in.")
        print(f"If that is not possible (server clock, storage), run the command again with {LIFT}.")
    return 0


def parse(argv: list[str]) -> tuple[str, bool] | None:
    names = [a for a in argv if a != LIFT]
    return (names[0], LIFT in argv) if len(names) == 1 and not names[0].startswith("--") else None


if __name__ == "__main__":
    arguments = parse(sys.argv[1:])
    if arguments is None:
        print(f"usage: python -m app.reset_2fa <username> [{LIFT}]")
        sys.exit(2)
    sys.exit(asyncio.run(main(*arguments)))
