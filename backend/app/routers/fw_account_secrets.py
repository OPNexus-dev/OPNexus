"""The actions on a firewall account that carry a secret (1.47, B-2b): set a password, set up a second factor (OTP), create an API key.

Each is **a person at a browser** (route flag ``s``: no API token, whatever its scope), needs ``accounts.deploy`` (administrators, or a role that was given it), asks for the
person's own OPNexus password once more, and answers with ``Cache-Control: no-store``. The secret of a call (the new password, the seed, the key and its secret) is in the
memory of that one call: ``services/fw_account_secret_service.py`` explains where it goes and where it never goes. These routes are not in the approval register: under the
four-eyes duty each runs only for a person who may roll out freely or who holds the ticket of ``fw_accounts.secret_ticket`` (``SECRET_STEP`` in the register)."""
import uuid

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.errors import ErrorCode, api_error
from app.models.fw_account import FwAccount
from app.models.host import OpnsenseHost
from app.models.user import AdminUser
from app.routers.auth import current_user, session_token
from app.schemas.fw_account import FwNewApiKey, FwNewOtp, FwSetPassword
from app.services import fw_account_secret_service as svc, fw_account_store as store

router = APIRouter(prefix="/fw-accounts", tags=["fw-accounts"])


def _no_store(response: Response) -> None:
    """The answer carries a secret (or the result of setting one): no browser, proxy or cache keeps it."""
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"


def _chosen(account: FwAccount, host_ids: list[uuid.UUID]) -> None:
    known = {d.host_id for d in account.deployments}
    if any(h not in known for h in host_ids) or len(set(host_ids)) != len(host_ids):
        raise api_error(409, ErrorCode.ACCOUNTS_NOT_DEPLOYED)


@router.post("/{account_id}/password")
async def set_password(account_id: uuid.UUID, body: FwSetPassword, request: Request, response: Response, user: AdminUser = Depends(current_user),
                       db: AsyncSession = Depends(get_db)):
    """Set the password of the account on the chosen firewalls (the same one on all). Not undoable (the old one is not written back). The password is not stored, logged
    or returned."""
    _no_store(response)
    account = await store.load_account(db, account_id)
    _chosen(account, body.host_ids)
    await svc.reauth(db, user, body.current_password.get_secret_value(), session_token(request))
    return {"hosts": await svc.set_password(db, user, account, body.host_ids, body.password.get_secret_value(), body.acknowledged_risks)}


@router.post("/{account_id}/otp/new")
async def new_otp(account_id: uuid.UUID, body: FwNewOtp, request: Request, response: Response, user: AdminUser = Depends(current_user), db: AsyncSession = Depends(get_db)):
    """Set up a second factor: OPNexus makes one seed, writes it to the chosen firewalls and answers ONCE with the seed and the ``otpauth://`` URI (the page draws the QR
    code). The seed is not stored or logged. Not undoable (the old seed is not written back)."""
    _no_store(response)
    account = await store.load_account(db, account_id)
    _chosen(account, body.host_ids)
    await svc.reauth(db, user, body.current_password.get_secret_value(), session_token(request))
    return await svc.new_otp(db, user, account, body.host_ids, body.issuer, body.acknowledged_risks)


@router.post("/{account_id}/hosts/{host_id}/api-keys")
async def create_api_key(account_id: uuid.UUID, host_id: uuid.UUID, body: FwNewApiKey, request: Request, response: Response, user: AdminUser = Depends(current_user),
                         db: AsyncSession = Depends(get_db)):
    """Create an API key for the account on one firewall. The key and its secret are in the answer ONCE: nobody can read the secret again (revoke the key and make a new
    one). Nothing of it is stored or logged."""
    _no_store(response)
    account = await store.load_account(db, account_id)
    if await db.get(OpnsenseHost, host_id) is None:
        raise api_error(404, ErrorCode.HOST_NICHT_GEFUNDEN)
    _chosen(account, [host_id])
    await svc.reauth(db, user, body.current_password.get_secret_value(), session_token(request))
    return await svc.create_api_key(db, user, account, host_id)
