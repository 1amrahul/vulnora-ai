"""In-process job runner with a stop signal.

The first release runs jobs in threads. The interface is small so a Celery or
RQ worker can replace it later without changing callers.
"""

from __future__ import annotations

import logging
import threading
from typing import Any, Callable

logger = logging.getLogger(__name__)


class JobManager:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._stops: dict[int, threading.Event] = {}
        self._threads: dict[int, threading.Thread] = {}
        self._kill_switch = threading.Event()

    def start(self, job_id: int, target: Callable[..., Any], *args: Any, **kwargs: Any) -> None:
        stop_event = threading.Event()
        if self._kill_switch.is_set():
            stop_event.set()
        with self._lock:
            self._stops[job_id] = stop_event
        kwargs.setdefault("stop_event", stop_event)
        thread = threading.Thread(
            target=self._run,
            args=(job_id, target, args, kwargs),
            name=f"vulnora-job-{job_id}",
            daemon=True,
        )
        with self._lock:
            self._threads[job_id] = thread
        thread.start()

    def _run(self, job_id: int, target: Callable[..., Any], args: tuple, kwargs: dict) -> None:
        try:
            target(*args, **kwargs)
        except Exception:  # pragma: no cover - surfaced through the job row
            logger.exception("job %s failed", job_id)
        finally:
            with self._lock:
                self._threads.pop(job_id, None)

    def stop_event(self, job_id: int) -> threading.Event:
        with self._lock:
            event = self._stops.get(job_id)
            if event is None:
                event = threading.Event()
                self._stops[job_id] = event
            return event

    def request_stop(self, job_id: int) -> bool:
        event = self.stop_event(job_id)
        was_running = self.is_running(job_id)
        event.set()
        return was_running

    def is_stop_requested(self, job_id: int) -> bool:
        with self._lock:
            event = self._stops.get(job_id)
        return bool(event and event.is_set())

    def is_running(self, job_id: int) -> bool:
        with self._lock:
            thread = self._threads.get(job_id)
        return bool(thread and thread.is_alive())

    def stop_all(self) -> None:
        """Emergency kill switch: stop every running job and block new ones."""
        self._kill_switch.set()
        with self._lock:
            events = list(self._stops.values())
        for event in events:
            event.set()

    def release_kill_switch(self) -> None:
        self._kill_switch.clear()

    @property
    def kill_switch_active(self) -> bool:
        return self._kill_switch.is_set()


job_manager = JobManager()
