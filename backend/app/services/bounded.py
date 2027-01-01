"""Ask many firewalls at the same time, but not all at once (the background rounds and fleet-wide reads)."""
import asyncio
from typing import Awaitable, Callable, Iterable, TypeVar

T = TypeVar("T")
R = TypeVar("R")

# Firewalls (or clusters) worked on at the same time by one round. One after the other, a round over 50 firewalls took longer
# than its interval and every unreachable firewall added its whole timeout to it.
PARALLEL = 8


async def map_bounded(fn: Callable[[T], Awaitable[R]], items: Iterable[T], limit: int = PARALLEL) -> list[R | BaseException]:
    """``fn`` over ``items``, at most ``limit`` at a time. One entry per item in order: the result, or the exception it raised
    (the caller decides; ``results_of`` raises the first one as a plain loop would have). ``fn`` must not use a database
    session: a session is not made for concurrent use."""
    slots = asyncio.Semaphore(limit)

    async def one(item: T) -> R:
        async with slots:
            return await fn(item)

    return await asyncio.gather(*(one(item) for item in items), return_exceptions=True)


def results_of(results: list) -> list:
    for result in results:
        if isinstance(result, BaseException):
            raise result
    return results
