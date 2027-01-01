from contextvars import ContextVar

from sqlalchemy.ext.asyncio import AsyncConnection, AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase

from app.config import settings


class Base(DeclarativeBase):
    pass


engine = create_async_engine(settings.database_url, pool_pre_ping=True)
# Outside the request pool. Requests that wait for the write lock (``policy_service.policy_lock``) keep their pool connection
# while they wait, so whoever HOLDS that lock must not depend on the pool: a waiting queue of 15 would stop it half-way
# through a rollout. Everything the holder needs beyond the connection it already has comes from this second pool: it never
# makes anybody wait in normal work (at most 40 connections, far more than one holder needs), and it keeps a few connections so that
# a session does not cost a new one.
side_engine = create_async_engine(settings.database_url, pool_pre_ping=True, pool_size=5, max_overflow=35)

# Set for a task (and the tasks it starts) once it has taken the write lock: its further sessions come from ``side_engine``.
write_lock_taken: ContextVar[bool] = ContextVar("opnexus_write_lock_taken", default=False)


class AppSession(AsyncSession):
    def __init__(self, bind=None, **kwargs):
        super().__init__(bind=side_engine if write_lock_taken.get() else bind, **kwargs)
        self._own: AsyncConnection | None = None
        self._pooled_bind = None

    async def pin(self) -> AsyncConnection:
        """From here until it is closed this session works on one connection of its own, not on the pool: a commit then gives
        no connection back that would have to be asked for again. Only between two transactions (commit first)."""
        if self._own is None:
            if self.in_transaction():
                raise RuntimeError("A session can only be moved to its own connection between two transactions")
            own = await side_engine.connect()
            self._own, self._pooled_bind = own, self.sync_session.bind
            self.sync_session.bind = own.sync_connection
        return self._own

    async def close(self) -> None:
        try:
            await super().close()
        finally:
            own, self._own = self._own, None
            if own is not None:
                self.sync_session.bind = self._pooled_bind
                await own.close()


SessionLocal = async_sessionmaker(engine, class_=AppSession, expire_on_commit=False)


async def get_db() -> AsyncSession:
    write_lock_taken.set(False)      # a new request holds nothing, whatever task it was started from
    async with SessionLocal() as session:
        yield session
