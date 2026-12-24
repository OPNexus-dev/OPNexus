"""Git export of the backups (1.47, A-11): settings, status and "export now". Admin only (``settings.view`` to read, ``backups.settings`` to change or run).

The settings are off by default. The access token and the SSH key are stored like the SMTP and S3 secrets (``notification_secret_store``) and are never
returned: the page only learns whether one is set. The run itself lives in ``services/git_export_service.py``.
"""
from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.errors import ErrorCode, api_error
from app.models.git_export import GitExportState
from app.models.host import OpnsenseHost
from app.models.user import AdminUser
from app.routers.auth import current_user
from app.schemas.git_export import GitExportHostRead, GitExportRead, GitExportUpdate
from app.services import edit_version, notification_secret_store
from app.services import git_export_service as svc

router = APIRouter(tags=["git-export"])


def _version(row) -> str:
    """What the form edits (not the run state); the token and the key count as hashes."""
    return edit_version.version_of(
        enabled=row.enabled, remote_url=row.remote_url, remote_branch=row.remote_branch, auth_kind=row.auth_kind, auth_user=row.auth_user,
        token=edit_version.secret_mark(svc.GIT_TOKEN), ssh_key=edit_version.secret_mark(svc.GIT_SSH_KEY))


async def _read(db: AsyncSession, *, credentials_cleared: bool = False) -> GitExportRead:
    row = await svc.get_settings(db)
    states = {s.host_id: s for s in await svc.list_states(db)}
    hosts = (await db.scalars(select(OpnsenseHost).where(OpnsenseHost.enabled.is_(True)).order_by(OpnsenseHost.name))).all()
    rows = [GitExportHostRead(host_id=str(h.id), host_name=h.name, commits=getattr(states.get(h.id), "commits", 0) or 0,
                              **{k: getattr(states.get(h.id), k, None) for k in ("last_commit", "last_commit_at", "last_run_at", "last_error")}) for h in hosts]
    return GitExportRead(
        enabled=row.enabled, remote_url=row.remote_url, remote_branch=row.remote_branch, auth_kind=row.auth_kind, auth_user=row.auth_user,
        token_set=row.token_set, ssh_key_set=row.ssh_key_set, last_run_at=row.last_run_at, last_ok_at=row.last_ok_at, last_commits=row.last_commits,
        last_error=row.last_error, push_pending=row.push_pending, last_push_at=row.last_push_at, last_push_error=row.last_push_error,
        git_available=svc.git_available(), hosts=rows, version=_version(row), credentials_cleared=credentials_cleared)


@router.get("/settings/git-export", response_model=GitExportRead)
async def read(db: AsyncSession = Depends(get_db), user: AdminUser = Depends(current_user)):
    return await _read(db)


@router.put("/settings/git-export", response_model=GitExportRead)
async def update(payload: GitExportUpdate, db: AsyncSession = Depends(get_db), user: AdminUser = Depends(current_user)):
    row = await svc.get_settings(db)
    await edit_version.check(db, payload.expected_version, _version(row), "settings", "git-export")
    try:        # everything is checked before anything changes
        url = None if payload.remote_url is None else (svc.validate_remote(payload.remote_url.strip()) if payload.remote_url.strip() else "")
        branch = None if payload.remote_branch is None else svc.validate_branch(payload.remote_branch.strip())
        if url:
            await svc.ensure_remote_resolved_safe(url)
    except svc.RemoteInvalid as exc:
        raise api_error(422, ErrorCode.GIT_EXPORT_REMOTE_INVALID, field=str(exc)) from exc
    if payload.enabled is not None:
        row.enabled = payload.enabled
    cleared = False
    if url is not None:
        # the token and the SSH key were entered for the server the export pushed to; another server must not get them (they would be sent to it at the next push)
        old, new = row.remote_url or None, url or None
        moved = old != new and (svc.remote_target(old) is None or svc.remote_target(old) != svc.remote_target(new))      # an unknown origin counts as moved
        if moved and (row.token_set or row.ssh_key_set):
            if row.token_set and payload.token is None:
                notification_secret_store.delete_secret(svc.GIT_TOKEN)
                row.token_set, cleared = False, True
            if row.ssh_key_set and payload.ssh_key is None:
                notification_secret_store.delete_secret(svc.GIT_SSH_KEY)
                row.ssh_key_set, cleared = False, True
        row.remote_url = url or None
        if not url:
            row.push_pending, row.last_push_error = False, None
    if branch is not None:
        row.remote_branch = branch
    if payload.auth_kind is not None:
        row.auth_kind = payload.auth_kind
    if payload.auth_user is not None:
        row.auth_user = payload.auth_user.strip() or None
    if payload.clear_token:
        notification_secret_store.delete_secret(svc.GIT_TOKEN)
        row.token_set = False
    elif payload.token is not None:
        notification_secret_store.save_secret(svc.GIT_TOKEN, payload.token)
        row.token_set = True
    if payload.clear_ssh_key:
        notification_secret_store.delete_secret(svc.GIT_SSH_KEY)
        row.ssh_key_set = False
    elif payload.ssh_key is not None:
        notification_secret_store.save_secret(svc.GIT_SSH_KEY, payload.ssh_key.strip())
        row.ssh_key_set = True
    await db.commit()
    return await _read(db, credentials_cleared=cleared)


@router.post("/settings/git-export/run")
async def run_now(db: AsyncSession = Depends(get_db), user: AdminUser = Depends(current_user)):
    """Export every firewall now (and push). Counts only; refused while the export is off."""
    if not (await svc.get_settings(db)).enabled:
        raise api_error(409, ErrorCode.GIT_EXPORT_DISABLED)
    return await svc.run(db, force=True, trigger="manual")
