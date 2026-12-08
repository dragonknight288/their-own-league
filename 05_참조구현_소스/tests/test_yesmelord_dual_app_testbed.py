"""Pytest suite executing all 8 dual/multi-`yesMeLord` testbed scenarios."""

from __future__ import annotations

from pathlib import Path

import pytest

from testbed.scenarios import ALL_SCENARIOS


@pytest.mark.parametrize("scenario_fn", ALL_SCENARIOS, ids=lambda fn: fn.__name__)
async def test_yesmelord_testbed_scenario(scenario_fn, tmp_path: Path):
    res = await scenario_fn(tmp_path)
    assert res.passed is True, f"{res.scenario_id} failed: {res.error}"
    assert len(res.steps) >= 2
