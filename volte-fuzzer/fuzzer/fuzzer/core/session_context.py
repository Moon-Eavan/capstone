"""
Session Context - Data Binding Storage for Stateful Fuzzing.

This module provides SessionContext which:
- Stores dialog and transaction identifiers extracted from SIP messages
- Enables data binding between received responses and outgoing requests
- Tracks authentication information for 401/407 challenge-response
- Maintains SDP negotiation data

Usage:
    ctx = SessionContext(local_ip="10.0.0.2", remote_ip="10.0.0.1")

    # Extract data from response
    ctx.extract_from_response(sip_response)

    # Use bound data
    next_message = build_message(call_id=ctx.call_id, from_tag=ctx.from_tag)
"""

from __future__ import annotations

import logging
import re
import time
import uuid
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple

if TYPE_CHECKING:
    from fuzzer.sender import SipResponse
    from fuzzer.core.transitions import SipState


@dataclass
class SessionContext:
    """
    Session Context - Data Binding storage.

    Stores data extracted from received packets and
    provides dynamic injection for next packet generation.

    Attributes:
        call_id: SIP Call-ID header value
        from_tag: Tag parameter in From header
        to_tag: Tag parameter in To header (from response)
        cseq: CSeq number, incremented for each new request
        branch: Via branch parameter for transaction matching
        realm: Authentication realm from WWW-Authenticate
        nonce: Authentication nonce from WWW-Authenticate
        opaque: Authentication opaque from WWW-Authenticate
        qop: Authentication qop from WWW-Authenticate
        algorithm: Authentication algorithm (default: MD5)
        sdp_offer: SDP offer body
        sdp_answer: SDP answer body from response
        local_ip: Local IP address for Contact/Via headers
        local_port: Local SIP port (default: 5060)
        remote_ip: Remote server/UE IP address
        remote_port: Remote SIP port (default: 5060)
        via_branch: Branch from Via header in response
        via_received: Received parameter from Via
        via_rport: Rport parameter from Via
        route_set: List of Record-Route headers for dialog routing
        current_state: Current SIP state machine state
        state_history: List of (state, timestamp) tuples
    """

    # Scenario context (from JSON config)
    domain: str = "ims.mnc001.mcc001.3gppnetwork.org"
    caller: str = "111111"
    callee: str = "222222"

    # Dialog identifiers
    call_id: str = ""
    from_tag: str = ""
    to_tag: str = ""

    # Transaction identifiers
    cseq: int = 1
    branch: str = ""

    # Authentication info (from 401/407 response)
    realm: str = ""
    nonce: str = ""
    opaque: str = ""
    qop: str = ""
    algorithm: str = "MD5"
    nc: int = 0  # nonce count for auth

    # User credentials (for auth response)
    username: str = ""
    password: str = ""

    # SDP negotiation
    sdp_offer: str = ""
    sdp_answer: str = ""

    # Network info
    local_ip: str = ""
    local_port: int = 5060
    remote_ip: str = ""
    remote_port: int = 5060

    # Via header (response routing)
    via_branch: str = ""
    via_received: str = ""
    via_rport: int = 0

    # Record-Route (dialog routing)
    route_set: List[str] = field(default_factory=list)

    # Contact URI from remote
    remote_contact: str = ""

    # State tracking
    current_state: Optional[SipState] = None
    state_history: List[Tuple[Any, float]] = field(default_factory=list)

    # Session metadata
    created_at: float = field(default_factory=time.time)
    last_activity: float = field(default_factory=time.time)

    def __post_init__(self) -> None:
        """Initialize default values if not provided."""
        if not self.call_id:
            self.call_id = self.generate_call_id()
        if not self.from_tag:
            self.from_tag = self.generate_tag()
        if not self.branch:
            self.branch = self.generate_branch()

    @staticmethod
    def generate_call_id() -> str:
        """Generate unique Call-ID."""
        return f"{uuid.uuid4().hex}@fuzzer"

    @staticmethod
    def generate_tag() -> str:
        """Generate unique tag for From/To headers."""
        return uuid.uuid4().hex[:8]

    @staticmethod
    def generate_branch() -> str:
        """Generate unique branch parameter (RFC 3261 compliant)."""
        return f"z9hG4bK{uuid.uuid4().hex[:16]}"

    def bind(self, **kwargs: Any) -> None:
        """
        Bind data (store values extracted from received packet).

        Args:
            **kwargs: Key-value pairs to bind

        Example:
            ctx.bind(to_tag="abc123", nonce="xyz789")
        """
        for key, value in kwargs.items():
            if hasattr(self, key):
                setattr(self, key, value)
                logging.debug("Bound %s = %s", key, value[:50] if isinstance(value, str) and len(value) > 50 else value)
        self.last_activity = time.time()

    def extract_from_response(self, response: SipResponse) -> None:
        """
        Extract session data from SIP response.

        Automatically parses and binds:
        - To tag
        - Via branch
        - Auth challenge (401/407)
        - Record-Route
        - Contact
        - SDP body

        Args:
            response: Parsed SIP response object
        """
        headers = response.headers

        # To tag extraction
        if 'To' in headers:
            to_header = headers['To']
            if 'tag=' in to_header:
                self.to_tag = self._extract_param(to_header, 'tag')
                logging.debug("Extracted To-tag: %s", self.to_tag)

        # Via branch extraction (for response matching)
        if 'Via' in headers:
            via = headers['Via']
            if 'branch=' in via:
                self.via_branch = self._extract_param(via, 'branch')
            if 'received=' in via:
                self.via_received = self._extract_param(via, 'received')
            if 'rport=' in via:
                try:
                    self.via_rport = int(self._extract_param(via, 'rport'))
                except ValueError:
                    pass

        # 401/407 Authentication challenge
        if response.code in (401, 407):
            auth_header = headers.get('WWW-Authenticate') or headers.get('Proxy-Authenticate', '')
            if auth_header:
                self._parse_auth_header(auth_header)
                logging.debug("Extracted auth: realm=%s, nonce=%s", self.realm, self.nonce[:20] if self.nonce else "")

        # Record-Route (for dialog routing)
        if 'Record-Route' in headers:
            route = headers['Record-Route']
            if route not in self.route_set:
                self.route_set.insert(0, route)  # Insert at front per RFC 3261

        # Contact extraction
        if 'Contact' in headers:
            self.remote_contact = headers['Contact']

        # SDP body extraction (for 183/200 with SDP)
        if response.body and 'v=0' in response.body:
            self.sdp_answer = response.body
            logging.debug("Extracted SDP answer (%d bytes)", len(response.body))

        self.last_activity = time.time()

    def _extract_param(self, header: str, param: str) -> str:
        """Extract parameter value from SIP header."""
        pattern = rf'{param}=([^;>\s]+)'
        match = re.search(pattern, header)
        if match:
            return match.group(1).strip('"')
        return ""

    def _parse_auth_header(self, header: str) -> None:
        """
        Parse WWW-Authenticate or Proxy-Authenticate header.

        Format: Digest realm="...", nonce="...", qop="...", algorithm=MD5
        """
        patterns = {
            'realm': r'realm="([^"]+)"',
            'nonce': r'nonce="([^"]+)"',
            'opaque': r'opaque="([^"]+)"',
            'qop': r'qop="([^"]+)"',
            'algorithm': r'algorithm=(\w+)',
        }

        for field_name, pattern in patterns.items():
            match = re.search(pattern, header)
            if match:
                setattr(self, field_name, match.group(1))

    def compute_auth_response(self, method: str, uri: str) -> str:
        """
        Compute Digest authentication response.

        RFC 2617: response = MD5(HA1:nonce:HA2)
        where HA1 = MD5(username:realm:password)
        and HA2 = MD5(method:uri)

        Args:
            method: SIP method (INVITE, REGISTER, etc.)
            uri: Request URI

        Returns:
            Computed auth response string
        """
        import hashlib

        if not all([self.username, self.realm, self.nonce]):
            logging.warning("Missing auth credentials for digest computation")
            return ""

        # HA1 = MD5(username:realm:password)
        ha1 = hashlib.md5(
            f"{self.username}:{self.realm}:{self.password}".encode()
        ).hexdigest()

        # HA2 = MD5(method:uri)
        ha2 = hashlib.md5(
            f"{method}:{uri}".encode()
        ).hexdigest()

        # Response = MD5(HA1:nonce:HA2)
        if self.qop:
            # RFC 2617 qop=auth
            self.nc += 1
            nc_value = f"{self.nc:08x}"
            cnonce = uuid.uuid4().hex[:16]

            response = hashlib.md5(
                f"{ha1}:{self.nonce}:{nc_value}:{cnonce}:{self.qop}:{ha2}".encode()
            ).hexdigest()
        else:
            response = hashlib.md5(
                f"{ha1}:{self.nonce}:{ha2}".encode()
            ).hexdigest()

        return response

    def build_authorization_header(self, method: str, uri: str) -> str:
        """
        Build complete Authorization header value.

        Args:
            method: SIP method
            uri: Request URI

        Returns:
            Complete Authorization header value
        """
        response = self.compute_auth_response(method, uri)
        if not response:
            return ""

        header_parts = [
            f'Digest username="{self.username}"',
            f'realm="{self.realm}"',
            f'nonce="{self.nonce}"',
            f'uri="{uri}"',
            f'response="{response}"',
            f'algorithm={self.algorithm}',
        ]

        if self.opaque:
            header_parts.append(f'opaque="{self.opaque}"')

        if self.qop:
            header_parts.append(f'qop={self.qop}')
            header_parts.append(f'nc={self.nc:08x}')
            header_parts.append(f'cnonce="{uuid.uuid4().hex[:16]}"')

        return ', '.join(header_parts)

    def next_cseq(self) -> int:
        """Increment and return next CSeq number."""
        self.cseq += 1
        return self.cseq

    def new_branch(self) -> str:
        """Generate and set new branch for new transaction."""
        self.branch = self.generate_branch()
        return self.branch

    def reset_transaction(self) -> None:
        """Reset transaction-level data for new transaction."""
        self.branch = self.generate_branch()
        self.via_branch = ""
        self.via_received = ""
        self.via_rport = 0

    def reset_dialog(self) -> None:
        """Reset dialog-level data for new dialog."""
        self.call_id = self.generate_call_id()
        self.from_tag = self.generate_tag()
        self.to_tag = ""
        self.cseq = 1
        self.route_set.clear()
        self.remote_contact = ""
        self.sdp_offer = ""
        self.sdp_answer = ""
        self.reset_transaction()

    def reset_auth(self) -> None:
        """Reset authentication data."""
        self.realm = ""
        self.nonce = ""
        self.opaque = ""
        self.qop = ""
        self.nc = 0

    def reset(self) -> None:
        """Full reset to initial state."""
        self.reset_dialog()
        self.reset_auth()
        self.state_history.clear()
        self.current_state = None

    def record_state(self, state: SipState) -> None:
        """
        Record state transition.

        Args:
            state: New state
        """
        self.state_history.append((state, time.time()))
        self.current_state = state
        self.last_activity = time.time()

    def get_dialog_info(self) -> Dict[str, str]:
        """Get dialog identification info."""
        return {
            "call_id": self.call_id,
            "from_tag": self.from_tag,
            "to_tag": self.to_tag,
        }

    def to_dict(self) -> Dict[str, Any]:
        """Export context to dictionary."""
        return {
            "call_id": self.call_id,
            "from_tag": self.from_tag,
            "to_tag": self.to_tag,
            "cseq": self.cseq,
            "branch": self.branch,
            "local_ip": self.local_ip,
            "local_port": self.local_port,
            "remote_ip": self.remote_ip,
            "remote_port": self.remote_port,
            "realm": self.realm,
            "nonce": self.nonce,
            "route_set": self.route_set.copy(),
            "remote_contact": self.remote_contact,
            "current_state": str(self.current_state) if self.current_state else None,
            "created_at": self.created_at,
            "last_activity": self.last_activity,
        }

    def __repr__(self) -> str:
        return (
            f"SessionContext(call_id={self.call_id[:16]}..., "
            f"from_tag={self.from_tag}, to_tag={self.to_tag}, "
            f"cseq={self.cseq}, state={self.current_state})"
        )
