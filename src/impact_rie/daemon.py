"""Bounded, stoppable OSV polling daemon.

The daemon decides whether to observe by *advisory content*: fetched_at is
observation metadata, so polling the unchanged feed must not create a new
receipt every cycle. Transport and clock are injected for deterministic tests.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from threading import Event
from typing import Any, Callable, Mapping

from .feeds import OSV_QUERY_ENDPOINT, fetch_osv_snapshot
from .model import commitment
from .watch import WatchReceipt, WatchService


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class PollDaemon:
    service: WatchService
    queries: tuple[Mapping[str, Any], ...]
    clock: Callable[[], str] = utc_now
    opener: Callable[..., Any] | None = None
    endpoint: str = OSV_QUERY_ENDPOINT
    interval: float = 60.0
    cycles: int = 0
    _stop: Event = field(default_factory=Event, init=False)
    _last_content: str | None = field(default=None, init=False)
    _receipts: list[WatchReceipt] = field(default_factory=list, init=False)

    def __post_init__(self) -> None:
        if not isinstance(self.service, WatchService):
            raise ValueError("service must be a WatchService")
        self.queries = tuple(self.queries)
        if not self.queries:
            raise ValueError("at least one OSV query is required")
        if self.interval < 0:
            raise ValueError("interval must be non-negative")

    def stop(self) -> None:
        self._stop.set()

    def run(self, max_cycles: int | None = None) -> tuple[WatchReceipt, ...]:
        """Poll until stopped or until ``max_cycles`` complete cycles."""

        if max_cycles is not None and max_cycles < 0:
            raise ValueError("max_cycles must be non-negative")
        while not self._stop.is_set():
            if max_cycles is not None and self.cycles >= max_cycles:
                break
            snapshot = fetch_osv_snapshot(
                self.queries,
                self.clock(),
                opener=self.opener,
                endpoint=self.endpoint,
            )
            content = commitment(
                {"source": snapshot.source, "advisories": [a.to_dict() for a in snapshot.advisories]}
            )
            if content != self._last_content:
                self._last_content = content
                receipt = self.service.observe(snapshot, self.clock())
                if receipt is not None:
                    self._receipts.append(receipt)
            self.cycles += 1
            if max_cycles is not None and self.cycles >= max_cycles:
                break
            if self._stop.wait(self.interval):
                break
        return tuple(self._receipts)
