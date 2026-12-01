"""When the agent's own jobs last ran (schedule.py). Local scan schedules were removed in 8b."""

from __future__ import annotations

import json

from eagleeye.schedule import ScheduleState


def test_job_times_persist(tmp_path):
    path = tmp_path / "state.json"
    ScheduleState(path).mark_job("inventory", 1000.0)
    assert ScheduleState(path).job_time("inventory") == 1000.0
    assert ScheduleState(path).job_time("network") == 0.0


def test_corrupt_state_file_is_ignored(tmp_path):
    path = tmp_path / "state.json"
    path.write_text("{nope")
    assert ScheduleState(path).jobs == {}


def test_an_old_file_with_scan_schedules_still_loads_and_drops_them(tmp_path):
    path = tmp_path / "state.json"
    path.write_text(json.dumps({"schedules": {"a": "2026-10-11T10:00:00"}, "jobs": {"inventory": 5.0}}))
    state = ScheduleState(path)
    assert state.job_time("inventory") == 5.0
    state.mark_job("inventory", 6.0)
    assert "schedules" not in json.loads(path.read_text())


def test_times_another_agent_recorded_are_not_this_ones(tmp_path):
    path = tmp_path / "state.json"
    old = ScheduleState(path, "old-id")
    old.mark_job("inventory", 1000.0)
    assert ScheduleState(path, "old-id").job_time("inventory") == 1000.0
    new = ScheduleState(path, "new-id")                       # connected as another agent: inventory at once
    assert new.job_time("inventory") == 0.0
    new.mark_job("inventory", 2000.0)
    assert ScheduleState(path, "new-id").job_time("inventory") == 2000.0
    assert ScheduleState(path, "old-id").job_time("inventory") == 0.0
