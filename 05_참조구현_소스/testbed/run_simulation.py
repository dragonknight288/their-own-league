"""CLI simulation runner & Markdown report generator for the dual-yesMeLord testbed."""

from __future__ import annotations

import asyncio
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

from testbed.scenarios import ScenarioResult, run_all_scenarios

REPORT_PATH = Path(__file__).resolve().parent / "SIMULATION_REPORT.md"


def _render_markdown(results: list[ScenarioResult], generated_at: str) -> str:
    passed = sum(1 for r in results if r.passed)
    total = len(results)
    lines = [
        "# yesMeLord 듀얼·트라이 앱 그들만의리그(TOL) 테스트베드 시뮬레이션 리포트",
        "",
        f"- **실행 시각 (UTC)**: `{generated_at}`",
        f"- **종합 결과**: **`{passed}/{total} SCENARIOS PASSED`**",
        "- **연동 대상**: `C:\\Data\\Projects\\yesMeLord` (`yml.api.app`, `yml.league.service`, `DbVault`/`DbStore`, Gatekeeper `/vm-api/tools/*`) + `their_own_league` (`league_relay`) + `tol_core.AssistantMeshSDK` / `tol_relay`",
        "",
        "## 1. 테스트베드 아키텍처 (물리적 앱 분리)",
        "",
        "각 `yesMeLord` 앱 노드는 DB, Fernet 암호화 키, JWT 시크릿, 내부 VM 토큰을 서로 전혀 공유하지 않는 **독립 FastAPI 인스턴스**이며 오직 중립 릴레이 HTTP/ASGI 경유로만 통신합니다.",
        "",
        "```text",
        "┌──────────────────────────────┐        ┌──────────────────────────────┐",
        "│  yesMeLord App #1 (Lee)      │        │  yesMeLord App #2 (Minsu)    │",
        "│  - DB: yml_lee.db            │        │  - DB: yml_minsu.db          │",
        "│  - Vault: Fernet Key #1      │        │  - Vault: Fernet Key #2      │",
        "│  - VM Agent: 10.77.0.x       │        │  - VM Agent: 10.78.0.x       │",
        "└──────────────┬───────────────┘        └──────────────┬───────────────┘",
        "               │ TLS/HTTP (/v1/*)                      │ TLS/HTTP (/v1/*)",
        "               └───────────────► ┌─────────────────────┴─────────┐",
        "                                 │ Neutral League Relay (relay.db) │",
        "                                 │ (본문 미열람 · E2E 암호문/해시)   │",
        "                                 └──────────────▲──────────────────┘",
        "                                                │",
        "                               ┌────────────────┴───────────────┐",
        "                               │  yesMeLord App #3 (Jiwoo)      │",
        "                               │  - DB: yml_jiwoo.db / Key #3   │",
        "                               └────────────────────────────────┘",
        "```",
        "",
        "## 2. 시나리오 실행 요약",
        "",
        "| ID | 시나리오 | 결과 | 소요(ms) | 검증 요약 |",
        "| :--- | :--- | :---: | :---: | :--- |",
    ]
    for r in results:
        status = "PASS" if r.passed else "FAIL"
        lines.append(f"| `{r.scenario_id}` | {r.title} | **{status}** | `{r.duration_ms}` | {r.summary} |")

    lines.extend(["", "## 3. 시나리오별 상세 로그 및 텔레메트리", ""])
    for r in results:
        status = "PASS" if r.passed else "FAIL"
        lines.append(f"### {r.scenario_id}. {r.title} (`{status}`, `{r.duration_ms} ms`)")
        lines.append("")
        lines.append(f"- **결과 요약**: {r.summary}")
        for idx, step in enumerate(r.steps, start=1):
            lines.append(f"  {idx}. {step}")
        if r.telemetry:
            lines.append(f"- **관측 텔레메트리**: `{json.dumps(r.telemetry, ensure_ascii=False)}`")
        if r.error:
            lines.append(f"- **오류 상세**: `{r.error}`")
        lines.append("")

    return "\n".join(lines)


async def _main() -> int:
    results = await run_all_scenarios()
    now_str = datetime.now(UTC).isoformat(timespec="seconds")
    REPORT_PATH.write_text(_render_markdown(results, now_str), encoding="utf-8")

    passed = sum(1 for r in results if r.passed)
    total = len(results)
    print("=" * 84)
    print(f"yesMeLord Dual-App Testbed Simulation ({now_str})")
    print("-" * 84)
    for r in results:
        tag = "PASS" if r.passed else "FAIL"
        print(f"[{tag}] {r.scenario_id} ({r.duration_ms:7.1f} ms) | {r.title}")
        if r.error:
            print(f"       ERROR: {r.error}")
    print("-" * 84)
    print(f"{passed}/{total} SCENARIOS PASSED | Report: {REPORT_PATH}")
    print("=" * 84)
    return 0 if passed == total else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(_main()))
