"""
병렬 SIP 퍼징 실행기.

사용 예:
    from fuzzer.parallel import run_parallel_fuzz
    run_parallel_fuzz(config, max_workers=5)

지원 모드:
    - scenarios: 여러 시나리오를 동시에 실행
    - targets: 동일 시나리오를 여러 대상에 동시 전송
    - combined: scenarios + targets 조합 (가장 공격적)
"""

from __future__ import annotations

import logging
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Optional, Any

from .generator import generate_messages
from .sender import send_messages


@dataclass
class FuzzResult:
    """단일 퍼징 작업 결과."""
    worker_id: int
    scenario_name: str
    target: str
    messages_sent: int
    start_time: float
    end_time: float
    success: bool
    error: Optional[str] = None

    @property
    def duration(self) -> float:
        return self.end_time - self.start_time

    @property
    def rate(self) -> float:
        """초당 메시지 수."""
        if self.duration > 0:
            return self.messages_sent / self.duration
        return 0.0


@dataclass
class ParallelFuzzStats:
    """병렬 퍼징 통계."""
    total_workers: int = 0
    total_scenarios: int = 0
    total_messages: int = 0
    total_duration: float = 0.0
    results: List[FuzzResult] = field(default_factory=list)
    start_time: Optional[float] = None
    end_time: Optional[float] = None

    def add_result(self, result: FuzzResult):
        self.results.append(result)
        self.total_messages += result.messages_sent

    @property
    def success_count(self) -> int:
        return sum(1 for r in self.results if r.success)

    @property
    def failure_count(self) -> int:
        return sum(1 for r in self.results if not r.success)

    @property
    def avg_rate(self) -> float:
        rates = [r.rate for r in self.results if r.rate > 0]
        return sum(rates) / len(rates) if rates else 0.0

    @property
    def wall_clock_duration(self) -> float:
        if self.start_time and self.end_time:
            return self.end_time - self.start_time
        return 0.0

    def report(self) -> str:
        lines = [
            "=" * 60,
            "PARALLEL FUZZING REPORT",
            "=" * 60,
            f"Workers: {self.total_workers}",
            f"Total Scenarios Executed: {len(self.results)}",
            f"Total Messages Sent: {self.total_messages}",
            f"Wall Clock Time: {self.wall_clock_duration:.2f}s",
            f"Success: {self.success_count} | Failed: {self.failure_count}",
            f"Average Rate: {self.avg_rate:.2f} msg/s",
            "-" * 60,
            "DETAILED RESULTS:",
        ]
        for r in self.results:
            status = "✓" if r.success else "✗"
            lines.append(
                f"  [{status}] Worker {r.worker_id}: {r.scenario_name} → {r.target} "
                f"({r.messages_sent} msgs, {r.duration:.2f}s, {r.rate:.1f} msg/s)"
            )
            if r.error:
                lines.append(f"      Error: {r.error}")
        lines.append("=" * 60)
        return "\n".join(lines)


class ParallelFuzzer:
    """병렬 퍼징 실행기."""

    def __init__(
        self,
        max_workers: int = 5,
        mode: str = "scenarios",
        stats_callback: Optional[callable] = None,
    ):
        """
        Args:
            max_workers: 최대 동시 실행 워커 수
            mode: 'scenarios' | 'targets' | 'combined'
            stats_callback: 각 작업 완료 시 호출될 콜백
        """
        self.max_workers = max_workers
        self.mode = mode
        self.stats_callback = stats_callback
        self.stats = ParallelFuzzStats(total_workers=max_workers)
        self._lock = threading.Lock()
        self._worker_counter = 0

    def _get_worker_id(self) -> int:
        with self._lock:
            self._worker_counter += 1
            return self._worker_counter

    def _execute_single_scenario(
        self,
        scenario: Dict,
        target_override: Optional[Dict] = None,
        scenario_name: str = "unnamed",
    ) -> FuzzResult:
        """단일 시나리오 실행."""
        worker_id = self._get_worker_id()
        start_time = time.time()

        # 타겟 오버라이드 적용
        cfg = dict(scenario)
        if target_override:
            cfg["dst_ip"] = target_override.get("dst_ip", cfg.get("dst_ip"))
            cfg["dst_port"] = target_override.get("dst_port", cfg.get("dst_port"))

        target = f"{cfg.get('dst_ip', '?')}:{cfg.get('dst_port', '?')}"

        try:
            messages = generate_messages(cfg)
            send_messages(
                messages,
                dst_ip=cfg["dst_ip"],
                dst_port=int(cfg["dst_port"]),
                transport=str(cfg.get("transport", "UDP")),
                delay_ms=int(cfg.get("delay_ms", 0)),
            )

            result = FuzzResult(
                worker_id=worker_id,
                scenario_name=scenario_name,
                target=target,
                messages_sent=len(messages),
                start_time=start_time,
                end_time=time.time(),
                success=True,
            )
        except Exception as e:
            result = FuzzResult(
                worker_id=worker_id,
                scenario_name=scenario_name,
                target=target,
                messages_sent=0,
                start_time=start_time,
                end_time=time.time(),
                success=False,
                error=str(e),
            )

        with self._lock:
            self.stats.add_result(result)

        if self.stats_callback:
            self.stats_callback(result)

        return result

    def run(
        self,
        scenarios: List[Dict],
        targets: Optional[List[Dict]] = None,
        defaults: Optional[Dict] = None,
    ) -> ParallelFuzzStats:
        """
        병렬 퍼징 실행.

        Args:
            scenarios: 시나리오 설정 리스트
            targets: 타겟 리스트 (mode='targets' 또는 'combined'일 때 사용)
            defaults: 모든 시나리오에 적용될 기본값

        Returns:
            ParallelFuzzStats: 퍼징 결과 통계
        """
        # defaults 적용
        if defaults:
            merged_scenarios = []
            for s in scenarios:
                merged = dict(defaults)
                merged.update(s)
                # base_params 병합
                if "base_params" in defaults or "base_params" in s:
                    merged_base = dict(defaults.get("base_params", {}))
                    merged_base.update(s.get("base_params", {}))
                    merged["base_params"] = merged_base
                merged_scenarios.append(merged)
            scenarios = merged_scenarios

        # 실행할 작업 목록 생성
        tasks: List[tuple] = []

        if self.mode == "scenarios":
            # 각 시나리오를 병렬로 실행
            for idx, scenario in enumerate(scenarios):
                name = scenario.get("name", f"scenario_{idx + 1}")
                tasks.append((scenario, None, name))

        elif self.mode == "targets":
            # 첫 시나리오를 모든 타겟에 동시 전송
            if not targets:
                raise ValueError("mode='targets' requires 'targets' list")
            scenario = scenarios[0] if scenarios else {}
            name = scenario.get("name", "scenario_1")
            for idx, target in enumerate(targets):
                tasks.append((scenario, target, f"{name}_target_{idx + 1}"))

        elif self.mode == "combined":
            # 모든 시나리오 × 모든 타겟 조합
            if not targets:
                raise ValueError("mode='combined' requires 'targets' list")
            for s_idx, scenario in enumerate(scenarios):
                s_name = scenario.get("name", f"scenario_{s_idx + 1}")
                for t_idx, target in enumerate(targets):
                    tasks.append((scenario, target, f"{s_name}_target_{t_idx + 1}"))

        else:
            raise ValueError(f"Unknown mode: {self.mode}")

        self.stats.total_scenarios = len(tasks)
        self.stats.start_time = time.time()

        logging.info(
            "Starting parallel fuzzing: %d tasks with %d workers (mode=%s)",
            len(tasks),
            self.max_workers,
            self.mode,
        )

        # 병렬 실행
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = {
                executor.submit(self._execute_single_scenario, *task): task
                for task in tasks
            }

            for future in as_completed(futures):
                task = futures[future]
                try:
                    result = future.result()
                    logging.info(
                        "[Worker %d] Completed: %s → %s (%d msgs)",
                        result.worker_id,
                        result.scenario_name,
                        result.target,
                        result.messages_sent,
                    )
                except Exception as e:
                    logging.error("Task failed: %s - %s", task[2], e)

        self.stats.end_time = time.time()
        return self.stats


def run_parallel_fuzz(
    config: Dict[str, Any],
    ue_ip: Optional[str] = None,
    ue_port: Optional[int] = None,
) -> ParallelFuzzStats:
    """
    JSON 설정 기반 병렬 퍼징 실행.

    JSON 스키마:
    {
        "parallel": {
            "workers": 5,           # 동시 워커 수 (기본: 5)
            "mode": "scenarios"     # scenarios | targets | combined
        },
        "targets": [                # mode가 targets/combined일 때 필요
            {"dst_ip": "172.22.0.21", "dst_port": 5060},
            {"dst_ip": "10.20.20.2", "dst_port": 5060}
        ],
        "defaults": {...},          # 모든 시나리오에 적용될 기본값
        "sequence": [...]           # 시나리오 리스트
    }

    Args:
        config: 퍼징 설정 딕셔너리
        ue_ip: 타겟 IP 오버라이드
        ue_port: 타겟 포트 오버라이드

    Returns:
        ParallelFuzzStats: 퍼징 결과 통계
    """
    # 병렬 설정 추출
    parallel_cfg = config.get("parallel", {})
    max_workers = parallel_cfg.get("workers", 5)
    mode = parallel_cfg.get("mode", "scenarios")

    # 시나리오 추출
    if "sequence" in config:
        scenarios = config["sequence"]
    elif isinstance(config, list):
        scenarios = config
    else:
        # 단일 시나리오
        scenarios = [config]

    # defaults 추출
    defaults = config.get("defaults", {})

    # CLI 오버라이드 적용
    if ue_ip:
        defaults["dst_ip"] = ue_ip
    if ue_port is not None:
        defaults["dst_port"] = ue_port

    # 타겟 추출
    targets = config.get("targets", None)

    # 퍼저 실행
    fuzzer = ParallelFuzzer(max_workers=max_workers, mode=mode)
    stats = fuzzer.run(scenarios=scenarios, targets=targets, defaults=defaults)

    return stats


def create_parallel_config(
    base_scenario: Dict,
    workers: int = 5,
    mode: str = "scenarios",
    targets: Optional[List[Dict]] = None,
    variations: Optional[List[Dict]] = None,
) -> Dict:
    """
    병렬 퍼징 설정 생성 헬퍼.

    Args:
        base_scenario: 기본 시나리오 설정
        workers: 워커 수
        mode: 실행 모드
        targets: 타겟 리스트
        variations: 시나리오 변형 리스트

    Returns:
        병렬 퍼징 설정 딕셔너리
    """
    config = {
        "parallel": {
            "workers": workers,
            "mode": mode,
        },
        "defaults": base_scenario,
    }

    if targets:
        config["targets"] = targets

    if variations:
        config["sequence"] = variations
    else:
        config["sequence"] = [{}]  # defaults만 사용

    return config
