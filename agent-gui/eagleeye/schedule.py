"""When the agent's own periodic jobs last ran (the inventory, the network agent's crawl), kept in a
small JSON file next to the config so restarting the agent does not repeat or skip them.

(Local scan schedules were removed in step 8b: every scan starts from the dashboard, and each
network's discovery sensor runs the weekly scan the server queues.)
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional


class ScheduleState:
    """With `agent_id`, times another agent recorded (this computer connected before as another
    agent) are not this one's: a new agent collects its inventory at once."""

    def __init__(self, path: Optional[Path], agent_id: Optional[str] = None) -> None:
        self.path = path
        self.agent_id = agent_id
        # job name (e.g. "inventory") -> when it last started, epoch seconds
        self.jobs: dict[str, float] = {}
        self._load()

    def _load(self) -> None:
        if not self.path or not self.path.is_file():
            return
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            if self.agent_id is not None and data.get("agent_id") != self.agent_id:
                return
            self.jobs = {k: float(v) for k, v in (data.get("jobs") or {}).items()}
        except (OSError, ValueError, AttributeError, TypeError):
            self.jobs = {}

    def save(self) -> None:
        if not self.path:
            return
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            data: dict = {"jobs": {k: round(v, 1) for k, v in self.jobs.items()}}
            if self.agent_id is not None:
                data["agent_id"] = self.agent_id
            self.path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        except OSError:
            pass

    def job_time(self, name: str) -> float:
        """When the agent's job `name` last started (0 = never)."""
        return self.jobs.get(name, 0.0)

    def mark_job(self, name: str, when: float) -> None:
        self.jobs[name] = when
        self.save()
