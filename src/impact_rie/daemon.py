# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

"""Bounded, stoppable OSV polling daemon.

The daemon decides whether to observe by *advisory content*: fetched_at is
observation metadata, so polling the unchanged feed must not create a new
receipt every cycle. Transport and clock are injected for deterministic tests.
"""

from __future__ import annotations

import signal
import sqlite3
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from threading import Event
from typing import Any, Callable, Mapping

from .feeds import OSV_QUERY_ENDPOINT, FeedError, fetch_osv_snapshot
from .model import commitment
from .watch import WatchError, WatchReceipt, WatchService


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
    sleep: Callable[[float], None] = time.sleep
    page_limit: int = 20
    max_response_bytes: int = 16 * 1024 * 1024
    max_failures: int = 5
    backoff_base: float = 1.0
    backoff_cap: float = 60.0
    cycles: int = 0
    failures: int = 0
    log: list[dict[str, Any]] = field(default_factory=list)
    last_success_at: str | None = None
    _stop: Event = field(default_factory=Event, init=False)
    _last_content: str | None = field(default=None, init=False)
    _receipts: list[WatchReceipt] = field(default_factory=list, init=False)

    def __post_init__(self) -> None:
        if not isinstance(self.service, WatchService):
            raise ValueError("service must be a WatchService")
        self.queries = tuple(self.queries)
        if not self.queries:
            raise ValueError("at least one OSV query is required")
        if self.interval < 0 or self.backoff_base < 0 or self.backoff_cap < 0:
            raise ValueError("interval and backoff must be non-negative")
        if self.max_failures < 0:
            raise ValueError("max_failures must be non-negative")

    def stop(self) -> None:
        self._stop.set()

    def install_signal_handlers(self) -> None:
        """Make SIGTERM/SIGINT request a clean stop (main thread only)."""

        for signal_name in ("SIGTERM", "SIGINT"):
            signal.signal(getattr(signal, signal_name), lambda *_: self.stop())

    def _backoff(self) -> float:
        return min(self.backoff_cap, self.backoff_base * 2 ** max(0, self.failures - 1))

    def run(self, max_cycles: int | None = None) -> tuple[WatchReceipt, ...]:
        """Poll until stopped or until ``max_cycles`` attempts.

        Transient feed, filesystem and database errors are retried with
        exponential backoff; exceeding ``max_failures`` re-raises.
        """

        if max_cycles is not None and max_cycles < 0:
            raise ValueError("max_cycles must be non-negative")
        last_error: Exception | None = None
        while not self._stop.is_set():
            if max_cycles is not None and self.cycles >= max_cycles:
                break
            try:
                issued_at = self.clock()
                snapshot = fetch_osv_snapshot(
                    self.queries,
                    issued_at,
                    opener=self.opener,
                    endpoint=self.endpoint,
                    page_limit=self.page_limit,
                    max_response_bytes=self.max_response_bytes,
                )
                content = commitment(
                    {"source": snapshot.source, "advisories": [a.to_dict() for a in snapshot.advisories]}
                )
                if content != self._last_content:
                    self._last_content = content
                    receipt = self.service.observe(snapshot, issued_at)
                    if receipt is not None:
                        self._receipts.append(receipt)
                self.failures = 0
                last_error = None
                self.last_success_at = issued_at
                self.log.append({"cycle": self.cycles, "outcome": "ok"})
            except (FeedError, WatchError, OSError, sqlite3.Error) as error:
                self.failures += 1
                last_error = error
                self.log.append(
                    {"cycle": self.cycles, "outcome": "error", "error": str(error)}
                )
                if self.failures > self.max_failures:
                    raise
                self.cycles += 1
                if max_cycles is not None and self.cycles >= max_cycles:
                    break
                self.sleep(self._backoff())
                continue
            self.cycles += 1
            if max_cycles is not None and self.cycles >= max_cycles:
                break
            if self._stop.wait(self.interval):
                break
        # A bounded run that exhausted its attempts on a failure must not look
        # like success; an explicit stop returns cleanly.
        if last_error is not None and not self._stop.is_set():
            raise last_error
        return tuple(self._receipts)
