"""
Random Walk Explorer - State Space Exploration for Protocol Fuzzing.

This module provides random walk based exploration of the SIP state machine
to discover unexpected state transitions and potential vulnerabilities.

Theory:
    Random Walk explores the state machine by probabilistically selecting
    transitions based on weights. This helps:
    - Discover unreachable or rarely visited states
    - Find unexpected state transition sequences
    - Maximize state coverage
    - Trigger edge cases in protocol handling

Architecture:
    ┌─────────────────────────────────────────────────────────────────┐
    │                    RandomWalkExplorer                            │
    │                                                                  │
    │    [State Machine] ←────── Random Selection ←───── [Weights]    │
    │          │                                                       │
    │          ▼                                                       │
    │    [Execute Transition]                                          │
    │          │                                                       │
    │          ├──→ [Record Path]                                      │
    │          │                                                       │
    │          └──→ [Update Coverage]                                  │
    │                                                                  │
    │    [Exploration Strategies]                                      │
    │    ├── Pure Random Walk                                          │
    │    ├── Coverage-Guided Walk                                      │
    │    └── Targeted Walk (reach specific states)                     │
    └─────────────────────────────────────────────────────────────────┘

Usage:
    explorer = RandomWalkExplorer(state_machine)

    # Basic exploration
    results = explorer.explore(iterations=100, max_steps_per_iter=20)

    # Coverage-guided exploration
    results = explorer.explore_coverage_guided(target_coverage=80.0)

    # Find path to specific state
    path = explorer.find_path_to(SipState.CONNECTED)
"""

from __future__ import annotations

import logging
import random
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, TYPE_CHECKING

if TYPE_CHECKING:
    from fuzzer.core.state_machine import SipStateMachine
    from fuzzer.core.transitions import SipState, Transition
    from fuzzer.core.session_context import SessionContext


@dataclass
class ExplorationPath:
    """A single exploration path through the state machine."""
    transitions: List[Transition] = field(default_factory=list)
    states: List[SipState] = field(default_factory=list)
    start_time: float = field(default_factory=time.time)
    end_time: Optional[float] = None
    success: bool = True
    error: Optional[str] = None

    @property
    def length(self) -> int:
        return len(self.transitions)

    @property
    def duration(self) -> float:
        if self.end_time:
            return self.end_time - self.start_time
        return time.time() - self.start_time

    @property
    def final_state(self) -> Optional[SipState]:
        return self.states[-1] if self.states else None

    def add_step(self, transition: Transition, to_state: SipState) -> None:
        """Add a step to the path."""
        self.transitions.append(transition)
        self.states.append(to_state)

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "length": self.length,
            "transitions": [t.name for t in self.transitions],
            "states": [s.name for s in self.states],
            "duration": self.duration,
            "success": self.success,
            "error": self.error,
        }


@dataclass
class ExplorationResult:
    """Results from exploration run."""
    paths: List[ExplorationPath] = field(default_factory=list)
    visited_states: Set[SipState] = field(default_factory=set)
    visited_transitions: Set[str] = field(default_factory=set)
    total_iterations: int = 0
    total_steps: int = 0
    start_time: float = field(default_factory=time.time)
    end_time: Optional[float] = None

    # Coverage metrics
    state_coverage: float = 0.0
    transition_coverage: float = 0.0

    # Anomalies found
    anomalies: List[Dict[str, Any]] = field(default_factory=list)

    def add_path(self, path: ExplorationPath) -> None:
        """Add a completed path."""
        self.paths.append(path)
        self.total_steps += path.length

        for state in path.states:
            self.visited_states.add(state)
        for transition in path.transitions:
            self.visited_transitions.add(transition.name)

    def calculate_coverage(self, total_states: int, total_transitions: int) -> None:
        """Calculate coverage percentages."""
        if total_states > 0:
            self.state_coverage = len(self.visited_states) / total_states * 100
        if total_transitions > 0:
            self.transition_coverage = len(self.visited_transitions) / total_transitions * 100

    @property
    def duration(self) -> float:
        if self.end_time:
            return self.end_time - self.start_time
        return time.time() - self.start_time

    def summary(self) -> Dict[str, Any]:
        """Get summary of exploration results."""
        return {
            "total_iterations": self.total_iterations,
            "total_steps": self.total_steps,
            "unique_states": len(self.visited_states),
            "unique_transitions": len(self.visited_transitions),
            "state_coverage": f"{self.state_coverage:.1f}%",
            "transition_coverage": f"{self.transition_coverage:.1f}%",
            "duration": f"{self.duration:.1f}s",
            "anomalies_found": len(self.anomalies),
            "avg_path_length": self.total_steps / max(1, len(self.paths)),
        }


class RandomWalkExplorer:
    """
    Random Walk based state space explorer.

    Explores the SIP state machine by randomly selecting and executing
    transitions to discover new states and potential vulnerabilities.

    Attributes:
        sm: SIP state machine to explore
        visited_states: Set of visited states
        visited_transitions: Set of visited transitions
        paths: List of exploration paths
    """

    def __init__(self, state_machine: SipStateMachine):
        """
        Initialize explorer.

        Args:
            state_machine: State machine to explore
        """
        self.sm = state_machine
        self.visited_states: Set[SipState] = set()
        self.visited_transitions: Set[str] = set()
        self.paths: List[ExplorationPath] = []

    def explore(
        self,
        iterations: int = 100,
        max_steps_per_iter: int = 20,
        reset_between_iters: bool = True,
        step_delay: float = 0.1,
    ) -> ExplorationResult:
        """
        Execute random walk exploration.

        Args:
            iterations: Number of exploration iterations
            max_steps_per_iter: Maximum steps per iteration
            reset_between_iters: Reset state machine between iterations
            step_delay: Delay between steps (seconds)

        Returns:
            ExplorationResult with coverage statistics
        """
        result = ExplorationResult()

        logging.info(
            "🔍 Starting random walk: iterations=%d, max_steps=%d",
            iterations, max_steps_per_iter,
        )

        for i in range(iterations):
            if reset_between_iters:
                self.sm.reset()

            path = ExplorationPath()
            path.states.append(self.sm.current_state)

            for step in range(max_steps_per_iter):
                # Get available transitions
                available = self.sm.get_available_transitions()
                if not available:
                    break

                # Check for terminal state
                if self.sm.current_state.is_terminal():
                    break

                # Weighted random selection
                transition = self._weighted_select(available)
                if not transition:
                    break

                # Execute transition
                old_state = self.sm.current_state
                success = self.sm.execute_transition(transition)

                if success:
                    path.add_step(transition, self.sm.current_state)
                    self._check_for_anomalies(
                        result, old_state, self.sm.current_state, transition
                    )
                else:
                    path.error = f"Transition {transition.name} failed"
                    break

                # Delay
                if step_delay > 0:
                    time.sleep(step_delay)

            path.end_time = time.time()
            result.add_path(path)
            result.total_iterations += 1

            # Progress logging
            if (i + 1) % 10 == 0:
                logging.info(
                    "  Iteration %d/%d: %d states, %d transitions visited",
                    i + 1, iterations,
                    len(result.visited_states),
                    len(result.visited_transitions),
                )

        # Calculate final coverage
        result.end_time = time.time()
        self._calculate_coverage(result)

        logging.info("Random walk complete: %s", result.summary())
        return result

    def explore_coverage_guided(
        self,
        target_coverage: float = 80.0,
        max_iterations: int = 1000,
        max_steps_per_iter: int = 30,
    ) -> ExplorationResult:
        """
        Coverage-guided exploration.

        Prioritizes transitions that lead to unvisited states.

        Args:
            target_coverage: Target state coverage percentage
            max_iterations: Maximum iterations before giving up
            max_steps_per_iter: Maximum steps per iteration

        Returns:
            ExplorationResult
        """
        result = ExplorationResult()

        logging.info(
            "🎯 Starting coverage-guided walk: target=%.1f%%",
            target_coverage,
        )

        for i in range(max_iterations):
            self.sm.reset()
            path = ExplorationPath()
            path.states.append(self.sm.current_state)

            for step in range(max_steps_per_iter):
                available = self.sm.get_available_transitions()
                if not available or self.sm.current_state.is_terminal():
                    break

                # Prefer transitions to unvisited states
                transition = self._coverage_guided_select(available, result)
                if not transition:
                    break

                success = self.sm.execute_transition(transition)
                if success:
                    path.add_step(transition, self.sm.current_state)
                else:
                    break

            path.end_time = time.time()
            result.add_path(path)
            result.total_iterations += 1

            # Check coverage
            self._calculate_coverage(result)
            if result.state_coverage >= target_coverage:
                logging.info(
                    "Target coverage reached: %.1f%% >= %.1f%%",
                    result.state_coverage, target_coverage,
                )
                break

            if (i + 1) % 50 == 0:
                logging.info(
                    "  Iteration %d: coverage=%.1f%%",
                    i + 1, result.state_coverage,
                )

        result.end_time = time.time()
        logging.info("Coverage-guided walk complete: %s", result.summary())
        return result

    def find_path_to(
        self,
        target_state: SipState,
        max_attempts: int = 1000,
        max_steps: int = 50,
    ) -> Optional[ExplorationPath]:
        """
        Find a path to reach target state.

        Uses random walk with target-biased selection.

        Args:
            target_state: State to reach
            max_attempts: Maximum exploration attempts
            max_steps: Maximum steps per attempt

        Returns:
            Path to target state, or None if not found
        """
        logging.info("🎯 Searching for path to %s", target_state.name)

        for attempt in range(max_attempts):
            self.sm.reset()
            path = ExplorationPath()
            path.states.append(self.sm.current_state)

            for step in range(max_steps):
                if self.sm.current_state == target_state:
                    path.end_time = time.time()
                    logging.info(
                        "Found path to %s in %d attempts, %d steps",
                        target_state.name, attempt + 1, path.length,
                    )
                    return path

                available = self.sm.get_available_transitions()
                if not available or self.sm.current_state.is_terminal():
                    break

                # Prefer transitions to target state
                transition = self._target_biased_select(available, target_state)
                if not transition:
                    break

                success = self.sm.execute_transition(transition)
                if success:
                    path.add_step(transition, self.sm.current_state)
                else:
                    break

        logging.warning(
            "Could not find path to %s in %d attempts",
            target_state.name, max_attempts,
        )
        return None

    def _weighted_select(
        self,
        transitions: List[Transition],
    ) -> Optional[Transition]:
        """Select transition based on weights."""
        if not transitions:
            return None

        total_weight = sum(t.weight for t in transitions)
        if total_weight <= 0:
            return random.choice(transitions)

        r = random.uniform(0, total_weight)
        cumulative = 0

        for t in transitions:
            cumulative += t.weight
            if r <= cumulative:
                return t

        return transitions[-1]

    def _coverage_guided_select(
        self,
        transitions: List[Transition],
        result: ExplorationResult,
    ) -> Optional[Transition]:
        """
        Select transition favoring unvisited states/transitions.
        """
        if not transitions:
            return None

        # Separate into visited and unvisited
        unvisited = [
            t for t in transitions
            if t.name not in result.visited_transitions
            or t.to_state not in result.visited_states
        ]

        if unvisited:
            # Strongly prefer unvisited transitions
            return random.choice(unvisited)

        # Fall back to weighted selection
        return self._weighted_select(transitions)

    def _target_biased_select(
        self,
        transitions: List[Transition],
        target: SipState,
    ) -> Optional[Transition]:
        """
        Select transition biased toward target state.
        """
        if not transitions:
            return None

        # Check for direct transition to target
        direct = [t for t in transitions if t.to_state == target]
        if direct:
            return random.choice(direct)

        # Otherwise use weighted selection
        return self._weighted_select(transitions)

    def _check_for_anomalies(
        self,
        result: ExplorationResult,
        from_state: SipState,
        to_state: SipState,
        transition: Transition,
    ) -> None:
        """
        Check for anomalous behavior during transition.

        Anomalies include:
        - Unexpected state changes
        - Transitions that shouldn't succeed
        - Protocol violations
        """
        # Check for unexpected terminal states
        if to_state.is_terminal() and not from_state.is_terminal():
            if transition.to_state != to_state:
                result.anomalies.append({
                    "type": "unexpected_terminal",
                    "from_state": from_state.name,
                    "to_state": to_state.name,
                    "transition": transition.name,
                    "timestamp": time.time(),
                })

    def _calculate_coverage(self, result: ExplorationResult) -> None:
        """Calculate coverage statistics."""
        from fuzzer.core.transitions import SipState

        # Count non-terminal states
        all_states = [s for s in SipState]
        all_transitions = self.sm.transitions.get_all_transitions()

        result.calculate_coverage(len(all_states), len(all_transitions))

    def analyze_paths(self) -> Dict[str, Any]:
        """
        Analyze collected paths.

        Returns statistics about exploration patterns.
        """
        if not self.paths:
            return {"error": "No paths to analyze"}

        lengths = [p.length for p in self.paths]
        durations = [p.duration for p in self.paths]

        # Find most common transitions
        transition_counts: Dict[str, int] = {}
        for path in self.paths:
            for t in path.transitions:
                transition_counts[t.name] = transition_counts.get(t.name, 0) + 1

        # Find most common state sequences
        state_sequences: Dict[str, int] = {}
        for path in self.paths:
            if len(path.states) >= 2:
                for i in range(len(path.states) - 1):
                    seq = f"{path.states[i].name} → {path.states[i+1].name}"
                    state_sequences[seq] = state_sequences.get(seq, 0) + 1

        return {
            "total_paths": len(self.paths),
            "avg_path_length": sum(lengths) / len(lengths),
            "max_path_length": max(lengths),
            "min_path_length": min(lengths),
            "avg_duration": sum(durations) / len(durations),
            "top_transitions": sorted(
                transition_counts.items(),
                key=lambda x: x[1],
                reverse=True,
            )[:10],
            "top_state_sequences": sorted(
                state_sequences.items(),
                key=lambda x: x[1],
                reverse=True,
            )[:10],
        }

    def reset(self) -> None:
        """Reset explorer state."""
        self.visited_states.clear()
        self.visited_transitions.clear()
        self.paths.clear()
        self.sm.reset()

    def __repr__(self) -> str:
        return (
            f"RandomWalkExplorer("
            f"visited_states={len(self.visited_states)}, "
            f"visited_transitions={len(self.visited_transitions)}, "
            f"paths={len(self.paths)})"
        )
