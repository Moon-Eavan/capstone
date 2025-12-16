"""
Race Condition Attack - INTERSTATE Stateful Race Condition Executor.

This module provides race condition attack capabilities by executing
ADB touch and SIP packet send simultaneously to trigger race conditions
in the UE's call state handling.

Attack Scenario:
    1. Fuzzer sends INVITE to UE
    2. UE enters RINGING state
    3. Simultaneously:
       - Thread A: ADB tap answer button (UE tries to accept)
       - Thread B: Send BYE packet (network tries to terminate)
    4. Race condition in UE's state handling

Architecture:
    ┌─────────────────────────────────────────────────────────────────┐
    │                    RaceConditionAttack                           │
    │                                                                  │
    │    ┌─────────────────────────────────────────────────────────┐  │
    │    │                ThreadPoolExecutor                        │  │
    │    │                                                          │  │
    │    │    ┌──────────┐           ┌──────────┐                  │  │
    │    │    │ Thread A │           │ Thread B │                  │  │
    │    │    │ ADB Tap  │           │ SIP BYE  │                  │  │
    │    │    └────┬─────┘           └────┬─────┘                  │  │
    │    │         │                      │                        │  │
    │    │         │ t=0ms                │ t=delay_ms             │  │
    │    │         ▼                      ▼                        │  │
    │    │    [UE Screen]           [UE SIP Stack]                 │  │
    │    └─────────────────────────────────────────────────────────┘  │
    └─────────────────────────────────────────────────────────────────┘

Usage:
    attack = RaceConditionAttack(state_machine)

    # Basic attack
    result = attack.execute(ctx)

    # Variable timing attack
    results = attack.execute_sweep(ctx, delay_range=(0, 100), steps=10)
"""

from __future__ import annotations

import logging
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, TYPE_CHECKING

if TYPE_CHECKING:
    from fuzzer.core.state_machine import SipStateMachine
    from fuzzer.core.session_context import SessionContext
    from fuzzer.core.transitions import SipState


@dataclass
class RaceConditionResult:
    """
    Result of a race condition attack attempt.

    Attributes:
        success: Whether both actions completed
        tap_success: Whether ADB tap succeeded
        bye_success: Whether BYE send succeeded
        tap_time: Timestamp when tap completed
        bye_time: Timestamp when BYE completed
        timing_delta_ms: Time difference between actions (ms)
        error: Error message if failed
        response_code: Response code received (if any)
        ue_state: Observed UE state after attack
    """
    success: bool = False
    tap_success: bool = False
    bye_success: bool = False
    tap_time: Optional[float] = None
    bye_time: Optional[float] = None
    timing_delta_ms: Optional[float] = None
    error: Optional[str] = None
    response_code: Optional[int] = None
    ue_state: Optional[str] = None
    delay_ms: float = 0.0  # Configured delay

    def __post_init__(self) -> None:
        """Calculate timing delta if both times available."""
        if self.tap_time and self.bye_time:
            self.timing_delta_ms = (self.bye_time - self.tap_time) * 1000

    @property
    def is_race_condition_triggered(self) -> bool:
        """
        Heuristic to detect if race condition was triggered.

        Indicators:
        - Both actions succeeded but unexpected response
        - Very small timing delta
        - Inconsistent UE state
        """
        if not self.success:
            return False

        # Very close timing suggests race
        if self.timing_delta_ms and abs(self.timing_delta_ms) < 10:
            return True

        # Unexpected response codes might indicate race
        if self.response_code and self.response_code not in (200, 481, 487):
            return True

        return False


@dataclass
class RaceSweepResult:
    """Result of a timing sweep attack."""
    results: List[RaceConditionResult] = field(default_factory=list)
    best_delay_ms: Optional[float] = None
    race_triggered_count: int = 0
    total_attempts: int = 0

    def analyze(self) -> Dict[str, Any]:
        """Analyze sweep results."""
        triggered = [r for r in self.results if r.is_race_condition_triggered]
        self.race_triggered_count = len(triggered)
        self.total_attempts = len(self.results)

        if triggered:
            # Find delay that triggered race most effectively
            delays = [r.delay_ms for r in triggered]
            self.best_delay_ms = sum(delays) / len(delays)

        return {
            "total_attempts": self.total_attempts,
            "race_triggered_count": self.race_triggered_count,
            "trigger_rate": f"{self.race_triggered_count / self.total_attempts * 100:.1f}%"
            if self.total_attempts else "N/A",
            "best_delay_ms": self.best_delay_ms,
            "timing_distribution": self._timing_distribution(),
        }

    def _timing_distribution(self) -> Dict[str, int]:
        """Get distribution of timing deltas."""
        buckets = {
            "<5ms": 0,
            "5-10ms": 0,
            "10-20ms": 0,
            "20-50ms": 0,
            ">50ms": 0,
        }

        for r in self.results:
            if r.timing_delta_ms is None:
                continue
            delta = abs(r.timing_delta_ms)
            if delta < 5:
                buckets["<5ms"] += 1
            elif delta < 10:
                buckets["5-10ms"] += 1
            elif delta < 20:
                buckets["10-20ms"] += 1
            elif delta < 50:
                buckets["20-50ms"] += 1
            else:
                buckets[">50ms"] += 1

        return buckets


class RaceConditionAttack:
    """
    Stateful Race Condition Attack.

    Executes race condition attacks by triggering ADB touch and
    SIP packet send simultaneously, exploiting timing vulnerabilities
    in UE call state handling.

    Attributes:
        state_machine: Reference to SIP state machine
        bye_delay_ms: Delay before BYE send (ms)
        max_workers: Maximum concurrent threads
    """

    def __init__(
        self,
        state_machine: SipStateMachine,
        bye_delay_ms: float = 50.0,
        max_workers: int = 2,
    ):
        """
        Initialize race condition attack.

        Args:
            state_machine: SIP state machine with handlers
            bye_delay_ms: Delay before BYE (ms)
            max_workers: Concurrent thread count
        """
        self.sm = state_machine
        self.bye_delay_ms = bye_delay_ms
        self.max_workers = max_workers
        self._executor = ThreadPoolExecutor(max_workers=max_workers)

    def execute(
        self,
        ctx: SessionContext,
        delay_ms: Optional[float] = None,
    ) -> RaceConditionResult:
        """
        Execute race condition attack.

        Simultaneously triggers:
        - ADB tap on answer button
        - SIP BYE packet (with optional delay)

        Args:
            ctx: Session context
            delay_ms: Override delay before BYE

        Returns:
            RaceConditionResult
        """
        delay = delay_ms if delay_ms is not None else self.bye_delay_ms
        result = RaceConditionResult(delay_ms=delay)

        # Verify prerequisites
        if not self.sm.adb_controller:
            result.error = "AdbController not configured"
            return result

        if not self.sm.packet_handler:
            result.error = "PacketHandler not configured"
            return result

        logging.info(
            "⚡ Executing race condition attack (delay=%.1fms)",
            delay,
        )

        try:
            # Submit concurrent tasks
            tap_future = self._executor.submit(self._task_adb_tap)
            bye_future = self._executor.submit(self._task_send_bye, ctx, delay)

            # Wait for completion
            tap_result = tap_future.result(timeout=10)
            bye_result = bye_future.result(timeout=10)

            result.tap_success = tap_result["success"]
            result.tap_time = tap_result["time"]
            result.bye_success = bye_result["success"]
            result.bye_time = bye_result["time"]
            result.response_code = bye_result.get("response_code")

            result.success = result.tap_success and result.bye_success

            # Calculate timing
            if result.tap_time and result.bye_time:
                result.timing_delta_ms = (result.bye_time - result.tap_time) * 1000

            logging.info(
                "Race condition result: tap=%s (%.3fs), bye=%s (%.3fs), delta=%.1fms",
                result.tap_success,
                result.tap_time or 0,
                result.bye_success,
                result.bye_time or 0,
                result.timing_delta_ms or 0,
            )

        except Exception as e:
            result.error = str(e)
            logging.error("Race condition attack failed: %s", e)

        return result

    def _task_adb_tap(self) -> Dict[str, Any]:
        """Thread task: ADB tap answer button."""
        start = time.perf_counter()
        success = self.sm.adb_controller.tap_answer_button()
        end = time.perf_counter()

        return {
            "success": success,
            "time": end,
            "duration": end - start,
        }

    def _task_send_bye(
        self,
        ctx: SessionContext,
        delay_ms: float,
    ) -> Dict[str, Any]:
        """Thread task: Send BYE with delay."""
        # Apply delay
        if delay_ms > 0:
            time.sleep(delay_ms / 1000.0)

        start = time.perf_counter()
        success = self.sm.packet_handler.send_bye(ctx, wait_response=True)
        end = time.perf_counter()

        return {
            "success": success,
            "time": end,
            "duration": end - start,
            "response_code": None,  # Would need to capture from sender
        }

    def execute_sweep(
        self,
        ctx: SessionContext,
        delay_range: tuple = (0, 100),
        steps: int = 10,
        repeat: int = 3,
    ) -> RaceSweepResult:
        """
        Execute timing sweep to find optimal race condition window.

        Varies the delay between ADB tap and BYE to find
        the timing window most likely to trigger race conditions.

        Args:
            ctx: Session context
            delay_range: (min_ms, max_ms) delay range
            steps: Number of delay steps to try
            repeat: Repetitions per delay

        Returns:
            RaceSweepResult with analysis
        """
        min_delay, max_delay = delay_range
        step_size = (max_delay - min_delay) / max(steps - 1, 1)

        sweep_result = RaceSweepResult()

        logging.info(
            "🔍 Starting race condition sweep: delay=%.1f-%.1fms, steps=%d, repeat=%d",
            min_delay, max_delay, steps, repeat,
        )

        for step in range(steps):
            delay = min_delay + step * step_size

            for rep in range(repeat):
                # Reset state machine for each attempt
                self.sm.reset()

                # Setup: Get to RINGING state
                if not self._setup_ringing_state(ctx):
                    logging.warning("Failed to reach RINGING state for delay=%.1fms", delay)
                    continue

                # Execute attack
                result = self.execute(ctx, delay_ms=delay)
                sweep_result.results.append(result)

                logging.info(
                    "  delay=%.1fms, rep=%d/%d: delta=%.1fms, triggered=%s",
                    delay, rep + 1, repeat,
                    result.timing_delta_ms or 0,
                    result.is_race_condition_triggered,
                )

                # Brief pause between attempts
                time.sleep(0.5)

        # Analyze results
        analysis = sweep_result.analyze()
        logging.info("Sweep complete: %s", analysis)

        return sweep_result

    def _setup_ringing_state(self, ctx: SessionContext) -> bool:
        """
        Setup state machine to RINGING state.

        Returns:
            True if successfully reached RINGING
        """
        # Send INVITE
        if not self.sm.trigger("send_invite"):
            return False

        # Wait for 180 Ringing (with event dispatcher)
        if self.sm.event_dispatcher:
            event = self.sm.event_dispatcher.wait_for_response(180, timeout=5.0)
            if event:
                self.sm.handle_sip_event(event)
                return self.sm.current_state.name == "RINGING"

        return False

    def execute_rapid_fire(
        self,
        ctx: SessionContext,
        count: int = 10,
        interval_ms: float = 50,
    ) -> List[RaceConditionResult]:
        """
        Execute rapid-fire race condition attempts.

        Sends multiple BYE packets in quick succession while
        tapping the answer button once.

        Args:
            ctx: Session context
            count: Number of BYE packets
            interval_ms: Interval between BYE packets

        Returns:
            List of results
        """
        results = []

        if not self.sm.adb_controller or not self.sm.packet_handler:
            logging.error("Controllers not configured")
            return results

        logging.info(
            "⚡ Executing rapid-fire race: count=%d, interval=%.1fms",
            count, interval_ms,
        )

        # Start tap in background
        tap_future = self._executor.submit(self._task_adb_tap)

        # Rapid-fire BYE packets
        for i in range(count):
            if interval_ms > 0 and i > 0:
                time.sleep(interval_ms / 1000.0)

            bye_result = self._task_send_bye(ctx, delay_ms=0)

            result = RaceConditionResult(
                bye_success=bye_result["success"],
                bye_time=bye_result["time"],
                delay_ms=i * interval_ms,
            )
            results.append(result)

        # Get tap result
        tap_result = tap_future.result(timeout=5)
        for result in results:
            result.tap_success = tap_result["success"]
            result.tap_time = tap_result["time"]
            result.success = result.tap_success and result.bye_success

            if result.tap_time and result.bye_time:
                result.timing_delta_ms = (result.bye_time - result.tap_time) * 1000

        return results

    def close(self) -> None:
        """Clean up executor resources."""
        self._executor.shutdown(wait=True)

    def __enter__(self) -> RaceConditionAttack:
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    def __repr__(self) -> str:
        return (
            f"RaceConditionAttack(delay={self.bye_delay_ms}ms, "
            f"workers={self.max_workers})"
        )
