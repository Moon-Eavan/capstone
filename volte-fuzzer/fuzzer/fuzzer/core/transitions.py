"""
State Transitions for INTERSTATE Stateful Protocol Fuzzer.

This module provides:
- SipState: RFC 3261 based SIP states
- TransitionType: Type of transition (SIP packet, ADB action, hybrid)
- Transition: State transition definition with actions and conditions

Usage:
    # Define a transition
    transition = Transition(
        name="send_invite",
        from_state=SipState.IDLE,
        to_state=SipState.CALLING,
        transition_type=TransitionType.SIP_SEND,
        action=lambda ctx: packet_handler.send_invite(ctx),
        weight=1.0,
    )
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import TYPE_CHECKING, Any, Callable, List, Optional

if TYPE_CHECKING:
    from fuzzer.core.session_context import SessionContext


class SipState(Enum):
    """
    RFC 3261 based SIP states.

    Covers both UAC (client) and UAS (server) perspectives.
    Extended for IMS/VoLTE specific states.
    """

    # Base states
    IDLE = auto()                    # Initial state, no active session

    # INVITE Transaction (UAC)
    CALLING = auto()                 # INVITE sent, waiting for response
    PROCEEDING = auto()              # 1xx provisional received (100 Trying)
    RINGING = auto()                 # 180 Ringing received
    EARLY_MEDIA = auto()             # 183 Session Progress with SDP

    # Session states
    INVITE_SENT = auto()             # INVITE sent (alias for detailed tracking)
    RINGING_ANSWERED = auto()        # Ringing state after ADB answer
    ACK_SENT = auto()                # ACK sent after 200 OK
    CONNECTED = auto()               # 200 OK + ACK, call established
    ESTABLISHED = auto()             # Call fully established
    BYE_SENT = auto()                # BYE sent, waiting for response

    # Termination states
    COMPLETED = auto()               # Final response received
    TERMINATED = auto()              # Session ended (BYE/CANCEL completed)

    # Error states
    FAILED = auto()                  # 4xx/5xx/6xx received

    # REGISTER states
    REGISTERING = auto()             # REGISTER sent
    REGISTERED = auto()              # 200 OK for REGISTER

    # Authentication states
    AUTH_REQUIRED = auto()           # 401/407 received, need auth response

    # IMS specific states
    SUBSCRIBING = auto()             # SUBSCRIBE sent
    SUBSCRIBED = auto()              # SUBSCRIBE accepted
    PUBLISHING = auto()              # PUBLISH sent

    def is_terminal(self) -> bool:
        """Check if this is a terminal state."""
        return self in (
            SipState.TERMINATED,
            SipState.FAILED,
            SipState.COMPLETED,
        )

    def is_in_dialog(self) -> bool:
        """Check if this state is within an established dialog."""
        return self in (
            SipState.CONNECTED,
            SipState.RINGING,
            SipState.EARLY_MEDIA,
            SipState.PROCEEDING,
        )


class TransitionType(Enum):
    """
    Transition type enumeration.

    Defines how a state transition is triggered:
    - SIP_SEND: Send SIP packet
    - SIP_RECEIVE: Receive SIP packet (auto-triggered)
    - ADB_TAP: ADB screen touch
    - ADB_KEYEVENT: ADB key event
    - ADB_SWIPE: ADB swipe gesture
    - TIMER: Timer expiration
    - HYBRID: Concurrent execution (race condition)
    """

    SIP_SEND = auto()           # Send SIP packet
    SIP_RECEIVE = auto()        # Receive SIP packet (automatic trigger)
    ADB_TAP = auto()            # ADB screen touch (first-class citizen)
    ADB_KEYEVENT = auto()       # ADB key event
    ADB_SWIPE = auto()          # ADB swipe gesture
    TIMER = auto()              # Timer expiration
    HYBRID = auto()             # Concurrent execution (race condition attack)

    def is_adb(self) -> bool:
        """Check if this is an ADB-based transition."""
        return self in (
            TransitionType.ADB_TAP,
            TransitionType.ADB_KEYEVENT,
            TransitionType.ADB_SWIPE,
        )

    def is_sip(self) -> bool:
        """Check if this is a SIP-based transition."""
        return self in (
            TransitionType.SIP_SEND,
            TransitionType.SIP_RECEIVE,
        )


@dataclass
class Transition:
    """
    State transition definition.

    Defines a transition between two states with:
    - Condition: Optional condition to check before transition
    - Action: Action to execute during transition
    - Weight: Probability weight for Random Walk selection
    - Fuzz fields: Fields that can be fuzzed during this transition

    Attributes:
        name: Unique name for this transition
        from_state: Source state
        to_state: Destination state
        transition_type: Type of transition
        condition: Optional condition function (returns bool)
        action: Optional action function to execute
        weight: Weight for Random Walk selection (higher = more likely)
        fuzzable: Whether this transition can be fuzzed
        fuzz_fields: List of fields that can be fuzzed
        description: Human-readable description
        timeout: Timeout for this transition (seconds)
        retry_count: Number of retries on failure
    """

    name: str
    from_state: SipState
    to_state: SipState
    transition_type: TransitionType

    # Transition logic
    condition: Optional[Callable[[SessionContext], bool]] = None
    action: Optional[Callable[[SessionContext], Any]] = None

    # Random Walk weight (higher = more likely to be selected)
    weight: float = 1.0

    # Fuzzing configuration
    fuzzable: bool = True
    fuzz_fields: List[str] = field(default_factory=list)

    # Metadata
    description: str = ""
    timeout: float = 5.0
    retry_count: int = 1

    def can_execute(self, context: SessionContext) -> bool:
        """
        Check if this transition can be executed.

        Args:
            context: Current session context

        Returns:
            True if transition can be executed
        """
        if self.condition is None:
            return True

        try:
            return self.condition(context)
        except Exception as e:
            logging.warning("Condition check failed for %s: %s", self.name, e)
            return False

    def execute(self, context: SessionContext) -> Any:
        """
        Execute the transition action.

        Args:
            context: Current session context

        Returns:
            Result from action, or None if no action
        """
        if self.action is None:
            return None

        for attempt in range(self.retry_count):
            try:
                result = self.action(context)
                logging.debug(
                    "Transition %s executed: %s → %s",
                    self.name,
                    self.from_state.name,
                    self.to_state.name,
                )
                return result
            except Exception as e:
                logging.warning(
                    "Transition %s failed (attempt %d/%d): %s",
                    self.name,
                    attempt + 1,
                    self.retry_count,
                    e,
                )
                if attempt == self.retry_count - 1:
                    raise

        return None

    def __hash__(self) -> int:
        return hash((self.name, self.from_state, self.to_state))

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Transition):
            return False
        return (
            self.name == other.name
            and self.from_state == other.from_state
            and self.to_state == other.to_state
        )

    def __repr__(self) -> str:
        return (
            f"Transition({self.name}: {self.from_state.name} → {self.to_state.name}, "
            f"type={self.transition_type.name}, weight={self.weight})"
        )


class TransitionRegistry:
    """
    Registry for managing state transitions.

    Provides:
    - Registration of transitions
    - Lookup by state
    - Validation of transition rules
    """

    def __init__(self) -> None:
        self._transitions: dict[SipState, list[Transition]] = {}
        self._by_name: dict[str, Transition] = {}

    def register(self, transition: Transition) -> None:
        """
        Register a transition.

        Args:
            transition: Transition to register
        """
        if transition.from_state not in self._transitions:
            self._transitions[transition.from_state] = []

        self._transitions[transition.from_state].append(transition)
        self._by_name[transition.name] = transition

        logging.debug("Registered transition: %s", transition.name)

    def get_transitions(self, state: SipState) -> list[Transition]:
        """
        Get all transitions from a state.

        Args:
            state: Source state

        Returns:
            List of transitions from this state
        """
        return self._transitions.get(state, [])

    def get_by_name(self, name: str) -> Optional[Transition]:
        """
        Get transition by name.

        Args:
            name: Transition name

        Returns:
            Transition or None
        """
        return self._by_name.get(name)

    def get_available(
        self,
        state: SipState,
        context: SessionContext,
        transition_type: Optional[TransitionType] = None,
    ) -> list[Transition]:
        """
        Get available transitions from a state that pass condition check.

        Args:
            state: Source state
            context: Session context for condition checking
            transition_type: Optional filter by transition type

        Returns:
            List of available transitions
        """
        transitions = self.get_transitions(state)

        available = []
        for t in transitions:
            if transition_type and t.transition_type != transition_type:
                continue
            if t.can_execute(context):
                available.append(t)

        return available

    def validate(self) -> list[str]:
        """
        Validate transition registry for potential issues.

        Returns:
            List of warning messages
        """
        warnings = []

        # Check for unreachable states
        all_states = set(SipState)
        reachable = {SipState.IDLE}

        for state in all_states:
            for t in self.get_transitions(state):
                reachable.add(t.to_state)

        unreachable = all_states - reachable
        if unreachable:
            warnings.append(
                f"Unreachable states: {[s.name for s in unreachable]}"
            )

        # Check for dead-end states (non-terminal without outgoing)
        for state in all_states:
            if not state.is_terminal() and not self.get_transitions(state):
                warnings.append(
                    f"Dead-end state without outgoing transitions: {state.name}"
                )

        return warnings

    def get_all_transitions(self) -> list[Transition]:
        """Get all registered transitions."""
        return list(self._by_name.values())

    def __len__(self) -> int:
        return len(self._by_name)

    def __repr__(self) -> str:
        return f"TransitionRegistry({len(self)} transitions)"


# Default SIP state transition weights
DEFAULT_WEIGHTS = {
    # Normal call flow transitions have higher weight
    "send_invite": 1.0,
    "recv_trying": 1.0,
    "recv_ringing": 1.0,
    "recv_200": 1.0,
    "send_ack": 1.0,
    "send_bye": 0.8,

    # ADB transitions have moderate weight
    "adb_answer_call": 0.5,
    "adb_reject_call": 0.3,
    "adb_end_call": 0.5,

    # Attack transitions have lower weight (less likely in random walk)
    "race_condition_attack": 0.1,

    # Error handling
    "recv_auth_challenge": 1.0,
    "send_auth_response": 1.0,
}
