"""
SIP State Machine - RFC 3261 Based Stateful Fuzzer Core.

This module provides the core state machine implementation with:
- RFC 3261 compliant state transitions
- ADB transitions as first-class citizens
- Random Walk exploration
- Event-driven reactive processing

Architecture:
    ┌─────────────────────────────────────────────────────────────────┐
    │                       SipStateMachine                            │
    │                                                                  │
    │  ┌─────────┐    ┌──────────┐    ┌─────────┐    ┌──────────┐    │
    │  │  IDLE   │───▶│ CALLING  │───▶│ RINGING │───▶│CONNECTED │    │
    │  └─────────┘    └──────────┘    └─────────┘    └──────────┘    │
    │       │              │              │              │            │
    │       ▼              ▼              ▼              ▼            │
    │  ┌─────────────────────────────────────────────────────────┐   │
    │  │              Transition Registry                         │   │
    │  │  [SIP_SEND] [ADB_TAP] [ADB_KEYEVENT] [TIMER] [HYBRID]   │   │
    │  └─────────────────────────────────────────────────────────┘   │
    └─────────────────────────────────────────────────────────────────┘

Usage:
    sm = SipStateMachine()
    sm.packet_handler = PacketHandler(sender)
    sm.adb_controller = AdbController()
    sm.event_dispatcher = EventDispatcher()

    # Start event listening
    sm.event_dispatcher.start(sm.context)

    # Execute transition
    sm.execute_transition(sm.get_transition("send_invite"))

    # Random Walk
    path = sm.random_walk(max_steps=10)
"""

from __future__ import annotations

import logging
import random
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Set, TYPE_CHECKING

from fuzzer.core.transitions import (
    SipState,
    Transition,
    TransitionRegistry,
    TransitionType,
)
from fuzzer.core.session_context import SessionContext

if TYPE_CHECKING:
    from fuzzer.handlers.packet_handler import PacketHandler
    from fuzzer.handlers.adb_controller import AdbController
    from fuzzer.handlers.event_dispatcher import EventDispatcher, SipEvent


@dataclass
class StateMachineStats:
    """State machine execution statistics."""
    total_transitions: int = 0
    successful_transitions: int = 0
    failed_transitions: int = 0
    states_visited: Set[SipState] = field(default_factory=set)
    transitions_used: Set[str] = field(default_factory=set)
    start_time: float = field(default_factory=time.time)

    def record_transition(self, transition: Transition, success: bool) -> None:
        """Record a transition execution."""
        self.total_transitions += 1
        if success:
            self.successful_transitions += 1
            self.states_visited.add(transition.to_state)
            self.transitions_used.add(transition.name)
        else:
            self.failed_transitions += 1

    @property
    def state_coverage(self) -> float:
        """Calculate state coverage percentage."""
        total_states = len([s for s in SipState if not s.is_terminal()])
        return len(self.states_visited) / total_states * 100 if total_states else 0

    @property
    def elapsed_time(self) -> float:
        """Get elapsed time in seconds."""
        return time.time() - self.start_time


class SipStateMachine:
    """
    RFC 3261 based SIP State Machine.

    Features:
    - Explicit state and transition definitions
    - SIP packets and ADB control treated equally
    - Random Walk exploration support
    - Event-driven reactive processing

    Attributes:
        current_state: Current SIP state
        context: Session context for data binding
        transitions: Transition registry
        packet_handler: Handler for SIP packet operations
        adb_controller: Controller for ADB operations
        event_dispatcher: Event dispatcher for reactive processing
        on_state_change: Callback for state change notifications
        stats: Execution statistics
    """

    def __init__(
        self,
        initial_state: SipState = SipState.IDLE,
        context: Optional[SessionContext] = None,
    ):
        """
        Initialize state machine.

        Args:
            initial_state: Starting state
            context: Session context (created if None)
        """
        self.current_state = initial_state
        self.context = context or SessionContext()
        self.context.current_state = initial_state

        # Transition registry
        self.transitions = TransitionRegistry()

        # Component references (set by user)
        self.packet_handler: Optional[PacketHandler] = None
        self.adb_controller: Optional[AdbController] = None
        self.event_dispatcher: Optional[EventDispatcher] = None

        # State change callback
        self.on_state_change: Optional[Callable[[SipState, SipState], None]] = None

        # Statistics
        self.stats = StateMachineStats()

        # Register default RFC 3261 transitions
        self._register_default_transitions()

    def _register_default_transitions(self) -> None:
        """Register RFC 3261 based default transitions."""

        # ===== INVITE Transaction (UAC) =====

        # IDLE → CALLING: Send INVITE
        self.transitions.register(Transition(
            name="send_invite",
            from_state=SipState.IDLE,
            to_state=SipState.CALLING,
            transition_type=TransitionType.SIP_SEND,
            action=lambda ctx: self._action_send_invite(ctx),
            weight=1.0,
            fuzz_fields=["From", "To", "Via", "Contact", "SDP"],
            description="Send INVITE to initiate call",
        ))

        # CALLING → PROCEEDING: Receive 100 Trying
        self.transitions.register(Transition(
            name="recv_trying",
            from_state=SipState.CALLING,
            to_state=SipState.PROCEEDING,
            transition_type=TransitionType.SIP_RECEIVE,
            condition=lambda ctx: True,  # Triggered by event
            weight=1.0,
            fuzzable=False,
            description="Receive 100 Trying",
        ))

        # PROCEEDING → RINGING: Receive 180 Ringing
        self.transitions.register(Transition(
            name="recv_ringing",
            from_state=SipState.PROCEEDING,
            to_state=SipState.RINGING,
            transition_type=TransitionType.SIP_RECEIVE,
            weight=1.0,
            fuzzable=False,
            description="Receive 180 Ringing",
        ))

        # CALLING → RINGING: Direct 180 (skip 100)
        self.transitions.register(Transition(
            name="recv_ringing_direct",
            from_state=SipState.CALLING,
            to_state=SipState.RINGING,
            transition_type=TransitionType.SIP_RECEIVE,
            weight=0.8,
            fuzzable=False,
            description="Receive 180 Ringing directly (no 100)",
        ))

        # RINGING → CONNECTED: Receive 200 OK + Send ACK
        self.transitions.register(Transition(
            name="recv_200_send_ack",
            from_state=SipState.RINGING,
            to_state=SipState.CONNECTED,
            transition_type=TransitionType.SIP_RECEIVE,
            action=lambda ctx: self._action_send_ack(ctx),
            weight=1.0,
            description="Receive 200 OK, send ACK",
        ))

        # ===== ADB Transitions (First-class Citizens) =====

        # RINGING → CONNECTED: ADB answer call
        self.transitions.register(Transition(
            name="adb_answer_call",
            from_state=SipState.RINGING,
            to_state=SipState.CONNECTED,
            transition_type=TransitionType.ADB_TAP,
            action=lambda ctx: self._action_adb_answer(ctx),
            weight=0.5,
            fuzzable=False,
            description="Answer call via ADB tap",
        ))

        # RINGING → TERMINATED: ADB reject call
        self.transitions.register(Transition(
            name="adb_reject_call",
            from_state=SipState.RINGING,
            to_state=SipState.TERMINATED,
            transition_type=TransitionType.ADB_TAP,
            action=lambda ctx: self._action_adb_reject(ctx),
            weight=0.3,
            fuzzable=False,
            description="Reject call via ADB tap",
        ))

        # CONNECTED → TERMINATED: ADB end call
        self.transitions.register(Transition(
            name="adb_end_call",
            from_state=SipState.CONNECTED,
            to_state=SipState.TERMINATED,
            transition_type=TransitionType.ADB_TAP,
            action=lambda ctx: self._action_adb_end(ctx),
            weight=0.5,
            fuzzable=False,
            description="End call via ADB tap",
        ))

        # ===== Session Termination =====

        # CONNECTED → TERMINATED: Send BYE
        self.transitions.register(Transition(
            name="send_bye",
            from_state=SipState.CONNECTED,
            to_state=SipState.TERMINATED,
            transition_type=TransitionType.SIP_SEND,
            action=lambda ctx: self._action_send_bye(ctx),
            weight=0.8,
            fuzz_fields=["Reason"],
            description="Send BYE to terminate session",
        ))

        # CALLING → TERMINATED: Send CANCEL
        self.transitions.register(Transition(
            name="send_cancel",
            from_state=SipState.CALLING,
            to_state=SipState.TERMINATED,
            transition_type=TransitionType.SIP_SEND,
            action=lambda ctx: self._action_send_cancel(ctx),
            weight=0.3,
            description="Send CANCEL to abort call",
        ))

        # PROCEEDING → TERMINATED: Send CANCEL
        self.transitions.register(Transition(
            name="send_cancel_proceeding",
            from_state=SipState.PROCEEDING,
            to_state=SipState.TERMINATED,
            transition_type=TransitionType.SIP_SEND,
            action=lambda ctx: self._action_send_cancel(ctx),
            weight=0.3,
            description="Send CANCEL during proceeding",
        ))

        # ===== Authentication =====

        # CALLING → AUTH_REQUIRED: Receive 401/407
        self.transitions.register(Transition(
            name="recv_auth_challenge",
            from_state=SipState.CALLING,
            to_state=SipState.AUTH_REQUIRED,
            transition_type=TransitionType.SIP_RECEIVE,
            weight=1.0,
            fuzzable=False,
            description="Receive 401/407 auth challenge",
        ))

        # AUTH_REQUIRED → CALLING: Send authenticated request
        self.transitions.register(Transition(
            name="send_auth_response",
            from_state=SipState.AUTH_REQUIRED,
            to_state=SipState.CALLING,
            transition_type=TransitionType.SIP_SEND,
            action=lambda ctx: self._action_send_invite_with_auth(ctx),
            weight=1.0,
            description="Send INVITE with auth response",
        ))

        # ===== Error Handling =====

        # CALLING → FAILED: Receive 4xx/5xx/6xx
        self.transitions.register(Transition(
            name="recv_error",
            from_state=SipState.CALLING,
            to_state=SipState.FAILED,
            transition_type=TransitionType.SIP_RECEIVE,
            weight=1.0,
            fuzzable=False,
            description="Receive error response",
        ))

        # ===== Race Condition (Hybrid) =====

        # RINGING → TERMINATED: Race condition attack
        self.transitions.register(Transition(
            name="race_condition_attack",
            from_state=SipState.RINGING,
            to_state=SipState.TERMINATED,
            transition_type=TransitionType.HYBRID,
            action=lambda ctx: self._action_race_condition(ctx),
            weight=0.1,  # Low probability in random walk
            fuzzable=False,
            description="Race condition: ADB tap + BYE simultaneously",
        ))

    # ===== Transition Actions =====

    def _action_send_invite(self, ctx: SessionContext) -> bool:
        """Action: Send INVITE."""
        if not self.packet_handler:
            logging.error("PacketHandler not configured")
            return False
        return self.packet_handler.send_invite(ctx)

    def _action_send_invite_with_auth(self, ctx: SessionContext) -> bool:
        """Action: Send INVITE with authentication."""
        if not self.packet_handler:
            logging.error("PacketHandler not configured")
            return False
        return self.packet_handler.send_invite_with_auth(ctx)

    def _action_send_ack(self, ctx: SessionContext) -> bool:
        """Action: Send ACK."""
        if not self.packet_handler:
            logging.error("PacketHandler not configured")
            return False
        return self.packet_handler.send_ack(ctx)

    def _action_send_bye(self, ctx: SessionContext) -> bool:
        """Action: Send BYE."""
        if not self.packet_handler:
            logging.error("PacketHandler not configured")
            return False
        return self.packet_handler.send_bye(ctx)

    def _action_send_cancel(self, ctx: SessionContext) -> bool:
        """Action: Send CANCEL."""
        if not self.packet_handler:
            logging.error("PacketHandler not configured")
            return False
        return self.packet_handler.send_cancel(ctx)

    def _action_adb_answer(self, ctx: SessionContext) -> bool:
        """Action: ADB tap answer button."""
        if not self.adb_controller:
            logging.error("AdbController not configured")
            return False
        return self.adb_controller.tap_answer_button()

    def _action_adb_reject(self, ctx: SessionContext) -> bool:
        """Action: ADB tap reject button."""
        if not self.adb_controller:
            logging.error("AdbController not configured")
            return False
        return self.adb_controller.tap_reject_button()

    def _action_adb_end(self, ctx: SessionContext) -> bool:
        """Action: ADB tap end button."""
        if not self.adb_controller:
            logging.error("AdbController not configured")
            return False
        return self.adb_controller.tap_end_button()

    def _action_race_condition(self, ctx: SessionContext) -> bool:
        """Action: Execute race condition attack."""
        from concurrent.futures import ThreadPoolExecutor, as_completed

        if not self.adb_controller or not self.packet_handler:
            logging.error("AdbController and PacketHandler required for race condition")
            return False

        logging.info("⚡ Executing race condition attack")

        with ThreadPoolExecutor(max_workers=2) as executor:
            # Submit both actions
            tap_future = executor.submit(self.adb_controller.tap_answer_button)
            bye_future = executor.submit(
                lambda: (time.sleep(0.05), self.packet_handler.send_bye(ctx))[-1]
            )

            # Wait for both
            tap_result = tap_future.result(timeout=5)
            bye_result = bye_future.result(timeout=5)

            success = tap_result and bye_result
            logging.info("Race condition result: tap=%s, bye=%s", tap_result, bye_result)
            return success

    # ===== State Machine Operations =====

    def add_transition(self, transition: Transition) -> None:
        """
        Add a custom transition.

        Args:
            transition: Transition to add
        """
        self.transitions.register(transition)

    def get_transition(self, name: str) -> Optional[Transition]:
        """
        Get transition by name.

        Args:
            name: Transition name

        Returns:
            Transition or None
        """
        return self.transitions.get_by_name(name)

    def get_available_transitions(
        self,
        transition_type: Optional[TransitionType] = None,
    ) -> List[Transition]:
        """
        Get available transitions from current state.

        Args:
            transition_type: Optional filter by type

        Returns:
            List of available transitions
        """
        return self.transitions.get_available(
            self.current_state,
            self.context,
            transition_type,
        )

    def execute_transition(self, transition: Transition) -> bool:
        """
        Execute a state transition.

        Args:
            transition: Transition to execute

        Returns:
            True if transition succeeded
        """
        # Verify current state
        if transition.from_state != self.current_state:
            logging.warning(
                "Transition %s requires state %s but current is %s",
                transition.name,
                transition.from_state.name,
                self.current_state.name,
            )
            return False

        # Check condition
        if not transition.can_execute(self.context):
            logging.debug("Transition %s condition not met", transition.name)
            return False

        # Record old state
        old_state = self.current_state
        self.context.state_history.append((old_state, time.time()))

        # Execute action
        success = True
        if transition.action:
            try:
                result = transition.execute(self.context)
                success = result is not False
            except Exception as e:
                logging.error("Transition %s action failed: %s", transition.name, e)
                success = False

        if success:
            # Update state
            self.current_state = transition.to_state
            self.context.current_state = transition.to_state
            self.context.record_state(transition.to_state)

            # Callback
            if self.on_state_change:
                try:
                    self.on_state_change(old_state, self.current_state)
                except Exception as e:
                    logging.error("State change callback failed: %s", e)

            logging.info(
                "State: %s → %s (via %s)",
                old_state.name,
                self.current_state.name,
                transition.name,
            )

        # Record statistics
        self.stats.record_transition(transition, success)

        return success

    def trigger(self, transition_name: str) -> bool:
        """
        Trigger a transition by name.

        Args:
            transition_name: Name of transition to execute

        Returns:
            True if transition succeeded
        """
        transition = self.get_transition(transition_name)
        if not transition:
            logging.warning("Unknown transition: %s", transition_name)
            return False
        return self.execute_transition(transition)

    # ===== Event Integration =====

    def handle_sip_event(self, event: SipEvent) -> bool:
        """
        Handle a SIP event (from EventDispatcher).

        Maps received responses/requests to appropriate transitions.

        Args:
            event: SIP event

        Returns:
            True if a transition was triggered
        """
        if event.is_response:
            return self._handle_response(event)
        else:
            return self._handle_request(event)

    def _handle_response(self, event: SipEvent) -> bool:
        """Handle SIP response event."""
        code = event.response_code

        # Map response codes to transitions
        if code == 100:
            return self.trigger("recv_trying")
        elif code == 180:
            if self.current_state == SipState.PROCEEDING:
                return self.trigger("recv_ringing")
            elif self.current_state == SipState.CALLING:
                return self.trigger("recv_ringing_direct")
        elif code == 200:
            return self.trigger("recv_200_send_ack")
        elif code in (401, 407):
            return self.trigger("recv_auth_challenge")
        elif 400 <= code < 700:
            return self.trigger("recv_error")

        return False

    def _handle_request(self, event: SipEvent) -> bool:
        """Handle SIP request event."""
        method = event.method

        if method == "BYE":
            # Received BYE, transition to TERMINATED
            if self.current_state == SipState.CONNECTED:
                self.current_state = SipState.TERMINATED
                self.context.current_state = SipState.TERMINATED
                logging.info("Received BYE, session terminated")
                return True

        return False

    def connect_event_dispatcher(self) -> None:
        """Connect event dispatcher to state machine."""
        if not self.event_dispatcher:
            logging.warning("EventDispatcher not configured")
            return

        # Set up event trigger callback
        self.event_dispatcher.on_state_trigger = self.handle_sip_event

    # ===== Random Walk =====

    def random_walk_step(self) -> Optional[Transition]:
        """
        Execute one random walk step.

        Selects a transition based on weights and executes it.

        Returns:
            Executed transition or None
        """
        available = self.get_available_transitions()
        if not available:
            return None

        # Weighted random selection
        total_weight = sum(t.weight for t in available)
        if total_weight <= 0:
            return None

        r = random.uniform(0, total_weight)
        cumulative = 0

        for transition in available:
            cumulative += transition.weight
            if r <= cumulative:
                if self.execute_transition(transition):
                    return transition
                break

        return None

    def random_walk(
        self,
        max_steps: int = 100,
        until_state: Optional[SipState] = None,
        step_delay: float = 0.1,
    ) -> List[Transition]:
        """
        Execute random walk exploration.

        Args:
            max_steps: Maximum number of steps
            until_state: Stop when reaching this state
            step_delay: Delay between steps in seconds

        Returns:
            List of executed transitions
        """
        path: List[Transition] = []

        for step in range(max_steps):
            # Check termination conditions
            if until_state and self.current_state == until_state:
                logging.info("Random walk reached target state: %s", until_state.name)
                break

            if self.current_state.is_terminal():
                logging.info("Random walk reached terminal state: %s", self.current_state.name)
                break

            # Execute step
            transition = self.random_walk_step()
            if transition:
                path.append(transition)
            else:
                logging.debug("No available transitions at step %d", step)
                break

            # Delay
            if step_delay > 0:
                time.sleep(step_delay)

        return path

    # ===== Reset =====

    def reset(self, state: SipState = SipState.IDLE) -> None:
        """
        Reset state machine to initial state.

        Args:
            state: State to reset to
        """
        self.current_state = state
        self.context.reset()
        self.context.current_state = state
        self.stats = StateMachineStats()
        logging.info("State machine reset to %s", state.name)

    # ===== Inspection =====

    def validate(self) -> List[str]:
        """
        Validate state machine configuration.

        Returns:
            List of warning messages
        """
        warnings = self.transitions.validate()

        if not self.packet_handler:
            warnings.append("PacketHandler not configured")
        if not self.adb_controller:
            warnings.append("AdbController not configured")
        if not self.event_dispatcher:
            warnings.append("EventDispatcher not configured")

        return warnings

    def get_state_info(self) -> Dict[str, Any]:
        """Get current state information."""
        return {
            "current_state": self.current_state.name,
            "is_terminal": self.current_state.is_terminal(),
            "is_in_dialog": self.current_state.is_in_dialog(),
            "available_transitions": [
                t.name for t in self.get_available_transitions()
            ],
            "context": self.context.to_dict(),
            "stats": {
                "total_transitions": self.stats.total_transitions,
                "successful_transitions": self.stats.successful_transitions,
                "failed_transitions": self.stats.failed_transitions,
                "state_coverage": f"{self.stats.state_coverage:.1f}%",
                "elapsed_time": f"{self.stats.elapsed_time:.1f}s",
            },
        }

    def __repr__(self) -> str:
        return (
            f"SipStateMachine(state={self.current_state.name}, "
            f"transitions={len(self.transitions)}, "
            f"stats={self.stats.total_transitions} executed)"
        )
