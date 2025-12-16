"""
Event Dispatcher - Event-driven Reactive Trigger System.

This module provides event-driven handling for SIP messages with:
- Automatic data binding from received packets
- Response code and method-based handler registration
- Threaded receiver and dispatcher for async operation

Architecture:
    [Network] ──UDP──→ [ReceiverThread] ──→ [EventQueue] ──→ [DispatcherThread]
                                                                    │
                                                                    ▼
                                                            [Handler Registry]
                                                                    │
                                                    ┌───────────────┼───────────────┐
                                                    ▼               ▼               ▼
                                            [on_response(180)]  [on_request(BYE)]  [catch_all]
                                                    │               │               │
                                                    └───────────────┴───────────────┘
                                                                    │
                                                                    ▼
                                                            [SessionContext.bind()]

Usage:
    dispatcher = EventDispatcher(bind_port=5060)

    # Register handlers
    dispatcher.on_response(180, handle_ringing)
    dispatcher.on_response(200, handle_ok)
    dispatcher.on_request("BYE", handle_bye)

    # Start listening
    dispatcher.start(session_context)

    # ... events are handled automatically ...

    dispatcher.stop()
"""

from __future__ import annotations

import logging
import queue
import socket
import threading
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Callable, Dict, List, Optional

if TYPE_CHECKING:
    from fuzzer.core.session_context import SessionContext


@dataclass
class SipEvent:
    """
    SIP event representation.

    Contains all parsed information from a received SIP message,
    whether it's a request or response.

    Attributes:
        event_type: 'request' or 'response'
        method: SIP method (INVITE, BYE, ACK, etc.) - for requests
        response_code: Status code (100, 180, 200, etc.) - for responses
        reason: Status reason phrase
        headers: Parsed headers dictionary
        body: Message body (SDP, etc.)
        raw: Raw message bytes
        timestamp: Event timestamp
        source_addr: Source address tuple (ip, port)
    """
    event_type: str               # 'request' or 'response'
    method: str = ""              # INVITE, BYE, ACK, etc.
    response_code: int = 0        # 100, 180, 200, 401, etc.
    reason: str = ""              # OK, Ringing, etc.
    headers: Dict[str, str] = field(default_factory=dict)
    body: str = ""
    raw: bytes = b""
    timestamp: float = 0.0
    source_addr: tuple = ("", 0)

    @property
    def is_request(self) -> bool:
        return self.event_type == "request"

    @property
    def is_response(self) -> bool:
        return self.event_type == "response"

    @property
    def is_provisional(self) -> bool:
        """Check if this is a provisional response (1xx)."""
        return 100 <= self.response_code < 200

    @property
    def is_success(self) -> bool:
        """Check if this is a success response (2xx)."""
        return 200 <= self.response_code < 300

    @property
    def is_error(self) -> bool:
        """Check if this is an error response (4xx/5xx/6xx)."""
        return self.response_code >= 400

    @property
    def is_auth_challenge(self) -> bool:
        """Check if this is an auth challenge (401/407)."""
        return self.response_code in (401, 407)

    def get_header(self, name: str, default: str = "") -> str:
        """Get header value (case-insensitive)."""
        # Try exact match first
        if name in self.headers:
            return self.headers[name]
        # Try case-insensitive
        for k, v in self.headers.items():
            if k.lower() == name.lower():
                return v
        return default

    def __repr__(self) -> str:
        if self.is_response:
            return f"SipEvent(response={self.response_code} {self.reason})"
        return f"SipEvent(request={self.method})"


# Handler type aliases
ResponseHandler = Callable[[SipEvent, 'SessionContext'], None]
RequestHandler = Callable[[SipEvent, 'SessionContext'], None]
CatchAllHandler = Callable[[SipEvent, 'SessionContext'], None]


class EventDispatcher:
    """
    Event-driven reactive trigger system.

    Listens for SIP messages, parses them, and dispatches to
    registered handlers. Automatically performs data binding
    on the session context.

    Thread Architecture:
    - ReceiverThread: Listens on UDP socket, parses, and queues events
    - DispatcherThread: Dequeues events and calls handlers

    Attributes:
        bind_port: UDP port to listen on
        bind_ip: IP address to bind to (default: 0.0.0.0)
        response_handlers: Handler registry by response code
        request_handlers: Handler registry by request method
        catch_all_handler: Handler for unmatched events
        auto_bind: Whether to automatically bind data to context
    """

    def __init__(
        self,
        bind_port: int = 5060,
        bind_ip: str = "0.0.0.0",
        auto_bind: bool = True,
    ):
        """
        Initialize event dispatcher.

        Args:
            bind_port: UDP port to listen on
            bind_ip: IP address to bind to
            auto_bind: Automatically bind data from events to context
        """
        self.bind_port = bind_port
        self.bind_ip = bind_ip
        self.auto_bind = auto_bind

        # Handler registries
        self.response_handlers: Dict[int, List[ResponseHandler]] = {}
        self.request_handlers: Dict[str, List[RequestHandler]] = {}
        self.catch_all_handler: Optional[CatchAllHandler] = None

        # State change callback for state machine integration
        self.on_state_trigger: Optional[Callable[[SipEvent], None]] = None

        # Event queue for async processing
        self.event_queue: queue.Queue[SipEvent] = queue.Queue()

        # Thread control
        self._receiver_thread: Optional[threading.Thread] = None
        self._dispatcher_thread: Optional[threading.Thread] = None
        self._running = False
        self._sock: Optional[socket.socket] = None

        # Session context reference
        self.context: Optional[SessionContext] = None

        # Statistics
        self.stats = {
            "events_received": 0,
            "events_dispatched": 0,
            "parse_errors": 0,
            "handler_errors": 0,
        }

    # ========== Handler Registration ==========

    def on_response(
        self,
        code: int,
        handler: ResponseHandler,
    ) -> 'EventDispatcher':
        """
        Register handler for specific response code.

        Args:
            code: SIP response code (100, 180, 200, 401, etc.)
            handler: Handler function (event, context) -> None

        Returns:
            self for chaining
        """
        if code not in self.response_handlers:
            self.response_handlers[code] = []
        self.response_handlers[code].append(handler)
        logging.debug("Registered handler for response %d", code)
        return self

    def on_request(
        self,
        method: str,
        handler: RequestHandler,
    ) -> 'EventDispatcher':
        """
        Register handler for specific request method.

        Args:
            method: SIP method (INVITE, BYE, ACK, etc.)
            handler: Handler function (event, context) -> None

        Returns:
            self for chaining
        """
        method = method.upper()
        if method not in self.request_handlers:
            self.request_handlers[method] = []
        self.request_handlers[method].append(handler)
        logging.debug("Registered handler for request %s", method)
        return self

    def on_any(self, handler: CatchAllHandler) -> 'EventDispatcher':
        """
        Register catch-all handler for unmatched events.

        Args:
            handler: Handler function (event, context) -> None

        Returns:
            self for chaining
        """
        self.catch_all_handler = handler
        return self

    def on_provisional(self, handler: ResponseHandler) -> 'EventDispatcher':
        """Register handler for all provisional responses (1xx)."""
        for code in range(100, 200):
            self.on_response(code, handler)
        return self

    def on_success(self, handler: ResponseHandler) -> 'EventDispatcher':
        """Register handler for all success responses (2xx)."""
        for code in range(200, 300):
            self.on_response(code, handler)
        return self

    def on_error(self, handler: ResponseHandler) -> 'EventDispatcher':
        """Register handler for all error responses (4xx-6xx)."""
        for code in range(400, 700):
            self.on_response(code, handler)
        return self

    # ========== Lifecycle Control ==========

    def start(self, context: SessionContext) -> None:
        """
        Start event dispatcher.

        Args:
            context: Session context for data binding
        """
        if self._running:
            logging.warning("EventDispatcher already running")
            return

        self.context = context
        self._running = True

        # Create UDP socket - bind to all ports on specified interface
        # Using port 0 allows us to receive packets sent to any port on this interface
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

        # Bind to all ports on the interface by using port 0
        # This enables receiving SIP packets regardless of destination port
        self._sock.bind((self.bind_ip, 0))
        self._sock.settimeout(0.5)  # For graceful shutdown

        # Get the actual bound port (for reference only)
        actual_bind_port = self._sock.getsockname()[1]

        # Start receiver thread
        self._receiver_thread = threading.Thread(
            target=self._receive_loop,
            name="SipReceiver",
            daemon=True,
        )
        self._receiver_thread.start()

        # Start dispatcher thread
        self._dispatcher_thread = threading.Thread(
            target=self._dispatch_loop,
            name="SipDispatcher",
            daemon=True,
        )
        self._dispatcher_thread.start()

        logging.info(
            "EventDispatcher started on %s (listening on all ports)",
            self.bind_ip,
        )

    def stop(self, timeout: float = 2.0) -> None:
        """
        Stop event dispatcher.

        Args:
            timeout: Thread join timeout
        """
        if not self._running:
            return

        self._running = False

        # Wait for threads
        if self._receiver_thread:
            self._receiver_thread.join(timeout=timeout)
        if self._dispatcher_thread:
            self._dispatcher_thread.join(timeout=timeout)

        # Close socket
        if self._sock:
            try:
                self._sock.close()
            except Exception:
                pass
            self._sock = None

        logging.info("EventDispatcher stopped")

    def is_running(self) -> bool:
        """Check if dispatcher is running."""
        return self._running

    # ========== Thread Loops ==========

    def _receive_loop(self) -> None:
        """Receiver thread loop."""
        while self._running:
            try:
                data, addr = self._sock.recvfrom(65535)
                event = self._parse_sip(data, addr)
                if event:
                    self.event_queue.put(event)
                    self.stats["events_received"] += 1
            except socket.timeout:
                continue
            except Exception as e:
                if self._running:
                    logging.error("Receive error: %s", e)
                    self.stats["parse_errors"] += 1

    def _dispatch_loop(self) -> None:
        """Dispatcher thread loop."""
        while self._running:
            try:
                event = self.event_queue.get(timeout=0.5)
                self._handle_event(event)
                self.stats["events_dispatched"] += 1
            except queue.Empty:
                continue
            except Exception as e:
                logging.error("Dispatch error: %s", e)
                self.stats["handler_errors"] += 1

    # ========== SIP Parsing ==========

    def _parse_sip(
        self,
        data: bytes,
        addr: tuple,
    ) -> Optional[SipEvent]:
        """
        Parse SIP message into SipEvent.

        Args:
            data: Raw message bytes
            addr: Source address (ip, port)

        Returns:
            SipEvent or None on parse failure
        """
        try:
            text = data.decode("utf-8", errors="ignore")
            lines = text.split("\r\n")

            if not lines or not lines[0]:
                return None

            first_line = lines[0]

            # Determine if response or request
            if first_line.startswith("SIP/2.0"):
                # Response: SIP/2.0 200 OK
                parts = first_line.split(" ", 2)
                if len(parts) < 3:
                    return None

                event = SipEvent(
                    event_type="response",
                    response_code=int(parts[1]),
                    reason=parts[2] if len(parts) > 2 else "",
                    raw=data,
                    timestamp=time.time(),
                    source_addr=addr,
                )
            else:
                # Request: INVITE sip:user@domain SIP/2.0
                parts = first_line.split()
                if len(parts) < 3:
                    return None

                event = SipEvent(
                    event_type="request",
                    method=parts[0],
                    raw=data,
                    timestamp=time.time(),
                    source_addr=addr,
                )

            # Parse headers
            body_start = 0
            for i, line in enumerate(lines[1:], 1):
                if not line.strip():
                    body_start = i + 1
                    break
                if ":" in line:
                    key, value = line.split(":", 1)
                    event.headers[key.strip()] = value.strip()

            # Extract body
            if body_start > 0 and body_start < len(lines):
                event.body = "\r\n".join(lines[body_start:])

            return event

        except Exception as e:
            logging.debug("SIP parse failed: %s", e)
            return None

    # ========== Event Handling ==========

    def _handle_event(self, event: SipEvent) -> None:
        """
        Handle a SIP event.

        1. Perform auto data binding
        2. Call registered handlers
        3. Trigger state machine if configured
        """
        # Auto data binding
        if self.auto_bind and self.context:
            self._bind_data(event)

        # Log event
        if event.is_response:
            logging.info(
                "📨 Received: %d %s (from %s:%d)",
                event.response_code,
                event.reason,
                event.source_addr[0],
                event.source_addr[1],
            )
        else:
            logging.info(
                "📨 Received: %s (from %s:%d)",
                event.method,
                event.source_addr[0],
                event.source_addr[1],
            )

        # Find and call handlers
        handlers_called = False

        if event.is_response:
            handlers = self.response_handlers.get(event.response_code, [])
            for handler in handlers:
                try:
                    handler(event, self.context)
                    handlers_called = True
                except Exception as e:
                    logging.error("Handler error for %d: %s", event.response_code, e)
        else:
            handlers = self.request_handlers.get(event.method, [])
            for handler in handlers:
                try:
                    handler(event, self.context)
                    handlers_called = True
                except Exception as e:
                    logging.error("Handler error for %s: %s", event.method, e)

        # Catch-all handler
        if not handlers_called and self.catch_all_handler:
            try:
                self.catch_all_handler(event, self.context)
            except Exception as e:
                logging.error("Catch-all handler error: %s", e)

        # State machine trigger
        if self.on_state_trigger:
            try:
                self.on_state_trigger(event)
            except Exception as e:
                logging.error("State trigger error: %s", e)

    def _bind_data(self, event: SipEvent) -> None:
        """
        Perform automatic data binding from event to context.

        Extracts and binds:
        - Call-ID
        - From/To tags
        - CSeq
        - Via branch
        - Auth challenge (401/407)
        - Record-Route
        - Contact
        """
        if not self.context:
            return

        headers = event.headers

        # Call-ID
        if "Call-ID" in headers:
            self.context.call_id = headers["Call-ID"]

        # From tag
        from_header = headers.get("From", "")
        if "tag=" in from_header:
            tag = from_header.split("tag=")[1].split(";")[0]
            # Only update from_tag if we're receiving (it's the remote's tag)
            if event.is_request:
                # For incoming requests, this is remote's from tag
                pass

        # To tag
        to_header = headers.get("To", "")
        if "tag=" in to_header:
            self.context.to_tag = to_header.split("tag=")[1].split(";")[0]

        # CSeq
        if "CSeq" in headers:
            cseq_parts = headers["CSeq"].split()
            if cseq_parts:
                try:
                    self.context.cseq = int(cseq_parts[0])
                except ValueError:
                    pass

        # Via branch
        if "Via" in headers:
            via = headers["Via"]
            if "branch=" in via:
                self.context.via_branch = via.split("branch=")[1].split(";")[0]
            if "received=" in via:
                self.context.via_received = via.split("received=")[1].split(";")[0]

        # Auth challenge (401/407)
        if event.is_auth_challenge:
            auth_header = (
                headers.get("WWW-Authenticate") or
                headers.get("Proxy-Authenticate", "")
            )
            if auth_header:
                self.context._parse_auth_header(auth_header)

        # Record-Route
        if "Record-Route" in headers:
            route = headers["Record-Route"]
            if route not in self.context.route_set:
                self.context.route_set.insert(0, route)

        # Contact
        if "Contact" in headers:
            self.context.remote_contact = headers["Contact"]

        # SDP body
        if event.body and "v=0" in event.body:
            self.context.sdp_answer = event.body

    # ========== Synchronous Waiting ==========

    def wait_for_response(
        self,
        code: int,
        timeout: float = 5.0,
    ) -> Optional[SipEvent]:
        """
        Wait for a specific response code.

        Args:
            code: Response code to wait for
            timeout: Maximum wait time

        Returns:
            SipEvent if received, None on timeout
        """
        result: Optional[SipEvent] = None
        event_received = threading.Event()

        def handler(event: SipEvent, ctx: SessionContext) -> None:
            nonlocal result
            result = event
            event_received.set()

        # Register temporary handler
        self.on_response(code, handler)

        # Wait for event
        event_received.wait(timeout=timeout)

        # Remove handler
        if code in self.response_handlers:
            self.response_handlers[code] = [
                h for h in self.response_handlers[code]
                if h != handler
            ]

        return result

    def wait_for_request(
        self,
        method: str,
        timeout: float = 5.0,
    ) -> Optional[SipEvent]:
        """
        Wait for a specific request method.

        Args:
            method: Request method to wait for
            timeout: Maximum wait time

        Returns:
            SipEvent if received, None on timeout
        """
        result: Optional[SipEvent] = None
        event_received = threading.Event()

        def handler(event: SipEvent, ctx: SessionContext) -> None:
            nonlocal result
            result = event
            event_received.set()

        # Register temporary handler
        method = method.upper()
        self.on_request(method, handler)

        # Wait for event
        event_received.wait(timeout=timeout)

        # Remove handler
        if method in self.request_handlers:
            self.request_handlers[method] = [
                h for h in self.request_handlers[method]
                if h != handler
            ]

        return result

    # ========== Statistics ==========

    def get_stats(self) -> Dict[str, Any]:
        """Get dispatcher statistics."""
        return {
            **self.stats,
            "queue_size": self.event_queue.qsize(),
            "response_handlers": len(self.response_handlers),
            "request_handlers": len(self.request_handlers),
            "is_running": self._running,
        }

    def reset_stats(self) -> None:
        """Reset statistics counters."""
        self.stats = {
            "events_received": 0,
            "events_dispatched": 0,
            "parse_errors": 0,
            "handler_errors": 0,
        }

    def __repr__(self) -> str:
        return (
            f"EventDispatcher(port={self.bind_port}, "
            f"running={self._running}, "
            f"handlers={len(self.response_handlers) + len(self.request_handlers)})"
        )
