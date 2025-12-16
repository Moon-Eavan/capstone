"""
Packet Handler - SIP Packet Build and Send.

This module provides SIP packet handling with SessionContext data binding.
Uses existing generator.py for message building and dumpipe.py for sending.

Architecture:
    [StateMachine] ──→ [PacketHandler] ──→ [DumpipeSender] ──→ [Network]
                            │
                            ▼
                    [SessionContext.bind()]

Usage:
    handler = PacketHandler(sender)

    # Send INVITE with context data binding
    success = handler.send_invite(ctx)

    # Send authenticated INVITE
    success = handler.send_invite_with_auth(ctx)

    # Send BYE
    success = handler.send_bye(ctx)
"""

from __future__ import annotations

import logging
import uuid
from typing import TYPE_CHECKING, Any, Dict, List, Optional

if TYPE_CHECKING:
    from fuzzer.core.session_context import SessionContext
    from fuzzer.dumpipe import DumpipeSender, DumpipeResult


class PacketHandler:
    """
    SIP Packet Handler.

    Builds and sends SIP packets using SessionContext for data binding.
    Integrates with the state machine for transition actions.

    Attributes:
        sender: DumpipeSender for network transmission
        default_transport: Default transport protocol (UDP/TCP)
    """

    def __init__(
        self,
        sender: DumpipeSender,
        default_transport: str = "UDP",
    ):
        """
        Initialize packet handler.

        Args:
            sender: DumpipeSender instance for transmission
            default_transport: Default transport protocol
        """
        self.sender = sender
        self.default_transport = default_transport

    def _build_config(
        self,
        msg_type: str,
        ctx: SessionContext,
        extra_params: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Build message configuration from context.

        Args:
            msg_type: SIP message type (INVITE, BYE, etc.)
            ctx: Session context
            extra_params: Additional parameters to override

        Returns:
            Configuration dictionary for generator
        """
        config = {
            "type": msg_type,
            "transport": self.default_transport,
            "dst_ip": ctx.remote_ip,
            "dst_port": ctx.remote_port,
            "base_params": {
                "domain": ctx.domain or ctx.remote_ip,
                "pcscf_host": ctx.remote_ip,
                "pcscf_port": ctx.remote_port,
                "from_user": ctx.caller or ctx.username or "fuzzer",
                "msisdn": ctx.callee or "1001",  # 템플릿은 {msisdn} 사용
                "call_id": ctx.call_id,
                "from_tag": ctx.from_tag,
                "cseq": ctx.cseq,
                "branch": ctx.branch,
                "contact_host": ctx.local_ip or ctx.remote_ip,
                "contact_port": ctx.local_port,
            }
        }

        # Add to_tag if present (for in-dialog requests)
        if ctx.to_tag:
            config["base_params"]["to_tag"] = ctx.to_tag

        # Add Route set if present
        if ctx.route_set:
            config["base_params"]["route"] = ", ".join(ctx.route_set)

        # Merge extra parameters
        if extra_params:
            for key, value in extra_params.items():
                if key == "base_params":
                    config["base_params"].update(value)
                else:
                    config[key] = value

        return config

    def _send(
        self,
        config: Dict[str, Any],
        ctx: SessionContext,
        wait_response: bool = False,
    ) -> DumpipeResult:
        """
        Build and send SIP message.

        Args:
            config: Message configuration
            ctx: Session context
            wait_response: Whether to wait for response

        Returns:
            DumpipeResult
        """
        from fuzzer.generator import generate_messages

        messages = generate_messages(config)
        if not messages:
            from fuzzer.dumpipe import DumpipeResult
            return DumpipeResult(
                message_index=0,
                target_msisdn="",
                target_ip=ctx.remote_ip,
                target_port=ctx.remote_port,
                sent_bytes=0,
                sent_time=0,
                success=False,
                error="No messages generated",
            )

        result = self.sender.send_direct(
            ctx.remote_ip,
            ctx.remote_port,
            messages[0],
            wait_response=wait_response,
        )

        return result

    # ========== INVITE Transaction ==========

    def send_invite(
        self,
        ctx: SessionContext,
        sdp_body: Optional[str] = None,
        wait_response: bool = False,
    ) -> DumpipeResult:
        """
        Send INVITE request.

        State Machine Transition: IDLE → CALLING

        Args:
            ctx: Session context (provides dialog info)
            sdp_body: Optional SDP body (or use default)
            wait_response: Whether to wait for response

        Returns:
            DumpipeResult with response if wait_response=True
        """
        # Generate new transaction identifiers
        ctx.new_branch()

        extra_params = {}
        if sdp_body:
            extra_params["base_params"] = {"sdp_body": sdp_body}

        config = self._build_config("INVITE", ctx, extra_params)
        result = self._send(config, ctx, wait_response)

        if result.success:
            logging.info(
                "📤 Sent INVITE (Call-ID: %s, CSeq: %d)",
                ctx.call_id[:16],
                ctx.cseq,
            )
            # Update context with sent values
            ctx.sdp_offer = config["base_params"].get("sdp_body", "")

        return result

    def send_invite_with_auth(
        self,
        ctx: SessionContext,
        wait_response: bool = False,
    ) -> bool:
        """
        Send INVITE with authentication response.

        State Machine Transition: AUTH_REQUIRED → CALLING

        Uses realm/nonce from context (extracted from 401/407).

        Args:
            ctx: Session context (must have auth data)
            wait_response: Whether to wait for response

        Returns:
            True if send succeeded
        """
        if not ctx.nonce:
            logging.warning("No auth nonce in context, cannot send auth INVITE")
            return False

        # Increment CSeq for new request
        ctx.next_cseq()
        ctx.new_branch()

        # Build authorization header
        uri = f"sip:{ctx.remote_ip}"
        auth_header = ctx.build_authorization_header("INVITE", uri)

        extra_params = {
            "base_params": {
                "authorization": auth_header,
            }
        }

        config = self._build_config("INVITE", ctx, extra_params)
        result = self._send(config, ctx, wait_response)

        if result.success:
            logging.info(
                "📤 Sent INVITE with auth (Call-ID: %s, CSeq: %d)",
                ctx.call_id[:16],
                ctx.cseq,
            )

        return result.success

    # ========== ACK ==========

    def send_ack(
        self,
        ctx: SessionContext,
        wait_response: bool = False,
    ) -> DumpipeResult:
        """
        Send ACK request.

        State Machine Transition: RINGING → CONNECTED (after 200 OK)

        Args:
            ctx: Session context
            wait_response: Whether to wait for response

        Returns:
            DumpipeResult
        """
        # ACK uses same CSeq as INVITE, but new branch
        ctx.new_branch()

        config = self._build_config("ACK", ctx)
        result = self._send(config, ctx, wait_response=wait_response)

        if result.success:
            logging.info(
                "📤 Sent ACK (Call-ID: %s)",
                ctx.call_id[:16],
            )

        return result

    # ========== BYE ==========

    def send_bye(
        self,
        ctx: SessionContext,
        reason: Optional[str] = None,
        wait_response: bool = False,
    ) -> DumpipeResult:
        """
        Send BYE request.

        State Machine Transition: CONNECTED → TERMINATED

        Args:
            ctx: Session context
            reason: Optional Reason header value
            wait_response: Whether to wait for response

        Returns:
            DumpipeResult
        """
        ctx.next_cseq()
        ctx.new_branch()

        extra_params = {}
        if reason:
            extra_params["base_params"] = {"reason": reason}

        config = self._build_config("BYE", ctx, extra_params)
        result = self._send(config, ctx, wait_response)

        if result.success:
            logging.info(
                "📤 Sent BYE (Call-ID: %s, CSeq: %d)",
                ctx.call_id[:16],
                ctx.cseq,
            )

        return result

    # ========== CANCEL ==========

    def send_cancel(
        self,
        ctx: SessionContext,
        wait_response: bool = False,
    ) -> DumpipeResult:
        """
        Send CANCEL request.

        State Machine Transition: CALLING/PROCEEDING → TERMINATED

        Args:
            ctx: Session context
            wait_response: Whether to wait for response

        Returns:
            DumpipeResult
        """
        # CANCEL uses same CSeq and branch as original INVITE
        config = self._build_config("CANCEL", ctx)
        result = self._send(config, ctx, wait_response)

        if result.success:
            logging.info(
                "📤 Sent CANCEL (Call-ID: %s)",
                ctx.call_id[:16],
            )

        return result

    # ========== PRACK ==========

    def send_prack(
        self,
        ctx: SessionContext,
        rseq: int,
        rack_cseq: int,
        rack_method: str = "INVITE",
        wait_response: bool = False,
    ) -> bool:
        """
        Send PRACK request (provisional ACK for 1xx).

        Args:
            ctx: Session context
            rseq: RSeq from the provisional response
            rack_cseq: CSeq of the original request
            rack_method: Method of the original request
            wait_response: Whether to wait for response

        Returns:
            True if send succeeded
        """
        ctx.next_cseq()
        ctx.new_branch()

        extra_params = {
            "base_params": {
                "rseq": rseq,
                "rack_cseq": rack_cseq,
                "rack_method": rack_method,
            }
        }

        config = self._build_config("PRACK", ctx, extra_params)
        result = self._send(config, ctx, wait_response)

        if result.success:
            logging.info("📤 Sent PRACK (RAck: %d %d %s)", rseq, rack_cseq, rack_method)

        return result.success

    # ========== UPDATE ==========

    def send_update(
        self,
        ctx: SessionContext,
        sdp_body: Optional[str] = None,
        wait_response: bool = False,
    ) -> bool:
        """
        Send UPDATE request.

        Args:
            ctx: Session context
            sdp_body: Optional SDP body
            wait_response: Whether to wait for response

        Returns:
            True if send succeeded
        """
        ctx.next_cseq()
        ctx.new_branch()

        extra_params = {}
        if sdp_body:
            extra_params["base_params"] = {"sdp_body": sdp_body}

        config = self._build_config("UPDATE", ctx, extra_params)
        result = self._send(config, ctx, wait_response)

        if result.success:
            logging.info("📤 Sent UPDATE (CSeq: %d)", ctx.cseq)

        return result.success

    # ========== REFER ==========

    def send_refer(
        self,
        ctx: SessionContext,
        refer_to: str,
        wait_response: bool = False,
    ) -> bool:
        """
        Send REFER request (call transfer).

        Args:
            ctx: Session context
            refer_to: Target URI for transfer
            wait_response: Whether to wait for response

        Returns:
            True if send succeeded
        """
        ctx.next_cseq()
        ctx.new_branch()

        extra_params = {
            "base_params": {
                "refer_to": refer_to,
            }
        }

        config = self._build_config("REFER", ctx, extra_params)
        result = self._send(config, ctx, wait_response)

        if result.success:
            logging.info("📤 Sent REFER to %s", refer_to)

        return result.success

    # ========== INFO ==========

    def send_info(
        self,
        ctx: SessionContext,
        body: str,
        content_type: str = "application/dtmf-relay",
        wait_response: bool = False,
    ) -> bool:
        """
        Send INFO request.

        Args:
            ctx: Session context
            body: INFO body content
            content_type: Content-Type header
            wait_response: Whether to wait for response

        Returns:
            True if send succeeded
        """
        ctx.next_cseq()
        ctx.new_branch()

        extra_params = {
            "base_params": {
                "info_body": body,
                "info_content_type": content_type,
            }
        }

        config = self._build_config("INFO", ctx, extra_params)
        result = self._send(config, ctx, wait_response)

        if result.success:
            logging.info("📤 Sent INFO (%d bytes)", len(body))

        return result.success

    # ========== OPTIONS ==========

    def send_options(
        self,
        ctx: SessionContext,
        wait_response: bool = True,
    ) -> DumpipeResult:
        """
        Send OPTIONS request (capability query).

        Args:
            ctx: Session context
            wait_response: Whether to wait for response

        Returns:
            DumpipeResult
        """
        ctx.next_cseq()
        ctx.new_branch()

        config = self._build_config("OPTIONS", ctx)
        result = self._send(config, ctx, wait_response)

        if result.success:
            logging.info("📤 Sent OPTIONS")

        return result

    # ========== REGISTER ==========

    def send_register(
        self,
        ctx: SessionContext,
        expires: int = 3600,
        wait_response: bool = True,
    ) -> DumpipeResult:
        """
        Send REGISTER request.

        Args:
            ctx: Session context
            expires: Registration expiry in seconds
            wait_response: Whether to wait for response

        Returns:
            DumpipeResult
        """
        ctx.next_cseq()
        ctx.new_branch()

        extra_params = {
            "base_params": {
                "expires": expires,
            }
        }

        config = self._build_config("REGISTER", ctx, extra_params)
        result = self._send(config, ctx, wait_response)

        if result.success:
            logging.info("📤 Sent REGISTER (expires=%d)", expires)

        return result

    def send_register_with_auth(
        self,
        ctx: SessionContext,
        expires: int = 3600,
        wait_response: bool = True,
    ) -> bool:
        """
        Send REGISTER with authentication.

        Args:
            ctx: Session context
            expires: Registration expiry
            wait_response: Whether to wait for response

        Returns:
            True if send succeeded
        """
        if not ctx.nonce:
            logging.warning("No auth nonce in context")
            return False

        ctx.next_cseq()
        ctx.new_branch()

        uri = f"sip:{ctx.remote_ip}"
        auth_header = ctx.build_authorization_header("REGISTER", uri)

        extra_params = {
            "base_params": {
                "expires": expires,
                "authorization": auth_header,
            }
        }

        config = self._build_config("REGISTER", ctx, extra_params)
        result = self._send(config, ctx, wait_response)

        if result.success:
            logging.info("📤 Sent REGISTER with auth")

        return result.success

    # ========== SUBSCRIBE ==========

    def send_subscribe(
        self,
        ctx: SessionContext,
        event_type: str = "reg",
        expires: int = 3600,
        wait_response: bool = False,
    ) -> bool:
        """
        Send SUBSCRIBE request.

        Args:
            ctx: Session context
            event_type: Event package to subscribe
            expires: Subscription duration
            wait_response: Whether to wait for response

        Returns:
            True if send succeeded
        """
        ctx.next_cseq()
        ctx.new_branch()

        extra_params = {
            "base_params": {
                "event_type": event_type,
                "expires": expires,
            }
        }

        config = self._build_config("SUBSCRIBE", ctx, extra_params)
        result = self._send(config, ctx, wait_response)

        if result.success:
            logging.info("📤 Sent SUBSCRIBE (event=%s)", event_type)

        return result.success

    # ========== MESSAGE ==========

    def send_message(
        self,
        ctx: SessionContext,
        body: str,
        content_type: str = "text/plain",
        wait_response: bool = False,
    ) -> bool:
        """
        Send MESSAGE request.

        Args:
            ctx: Session context
            body: Message body
            content_type: Content type
            wait_response: Whether to wait for response

        Returns:
            True if send succeeded
        """
        ctx.next_cseq()
        ctx.new_branch()

        extra_params = {
            "base_params": {
                "message_body": body,
                "content_type": content_type,
            }
        }

        config = self._build_config("MESSAGE", ctx, extra_params)
        result = self._send(config, ctx, wait_response)

        if result.success:
            logging.info("📤 Sent MESSAGE (%d bytes)", len(body))

        return result.success

    # ========== Response Sending ==========

    def send_response(
        self,
        ctx: SessionContext,
        code: int,
        reason: str,
        body: str = "",
    ) -> bool:
        """
        Send SIP response.

        Note: This is for server-side responses. The fuzzer typically
        acts as UAC (client), but may need to respond in some scenarios.

        Args:
            ctx: Session context
            code: Response code
            reason: Response reason phrase
            body: Optional response body

        Returns:
            True if send succeeded
        """
        # Build response manually (no generator template for responses)
        response_lines = [
            f"SIP/2.0 {code} {reason}",
            f"Via: SIP/2.0/{self.default_transport} {ctx.remote_ip}:{ctx.remote_port};branch={ctx.via_branch}",
            f"From: <sip:{ctx.username}@{ctx.remote_ip}>;tag={ctx.from_tag}",
            f"To: <sip:{ctx.username}@{ctx.remote_ip}>;tag={ctx.to_tag}",
            f"Call-ID: {ctx.call_id}",
            f"CSeq: {ctx.cseq} INVITE",
            f"Content-Length: {len(body)}",
        ]

        response = "\r\n".join(response_lines) + "\r\n\r\n" + body

        result = self.sender.send_direct(
            ctx.remote_ip,
            ctx.remote_port,
            response,
            wait_response=False,
        )

        if result.success:
            logging.info("📤 Sent %d %s response", code, reason)

        return result.success

    # ========== Reactive Response (Incoming INVITE) ==========

    def send_response_200ok_with_authinfo(
        self,
        event: "SipEvent",
        inject_authinfo: bool = True,
    ) -> bool:
        """
        Send 200 OK response to incoming INVITE with optional malicious Authentication-Info.

        Used in reactive scenarios where Fuzzer responds to incoming INVITE with
        crafted 200 OK containing payload (e.g., backslash injection in Authentication-Info).

        Args:
            event: SipEvent from EventDispatcher (contains parsed INVITE data)
            inject_authinfo: Whether to inject Authentication-Info header with payload

        Returns:
            True if send succeeded
        """
        try:
            # Extract response destination from event source
            dst_ip, dst_port = event.source_addr

            # Build 200 OK response
            response_lines = [
                "SIP/2.0 200 OK",
                f"Via: {event.via}",
                f"From: {event.from_header};tag={event.from_tag}",
                f"To: {event.to_header};tag=fuzzer_server_tag",
                f"Call-ID: {event.call_id}",
                f"CSeq: {event.cseq} INVITE",
                "Contact: <sip:fuzzer@172.22.0.21:5060>",
            ]

            # Add Authentication-Info header if requested
            if inject_authinfo:
                # Payload: backslash injection in rspauth field
                # {hex:5c} gets converted to actual backslash during message generation
                authinfo_header = (
                    'Authentication-Info: qop=auth, rspauth="6629fae49393a05397450978507c4ef1\\", '
                    'cnonce="deadbeef", nc=00000001'
                )
                response_lines.append(authinfo_header)

            response_lines.extend([
                "Content-Length: 0",
                "\r\n",
            ])

            response = "\r\n".join(response_lines)

            # Send response
            result = self.sender.send_direct(
                dst_ip,
                dst_port,
                response,
                wait_response=False,
            )

            if result.success:
                logging.info(
                    "📤 Sent 200 OK with Authentication-Info injection to %s:%d",
                    dst_ip,
                    dst_port,
                )
            else:
                logging.error(
                    "❌ Failed to send 200 OK response: %s",
                    result.error,
                )

            return result.success

        except Exception as e:
            logging.error("❌ Error sending 200 OK response: %s", e, exc_info=True)
            return False

    def __repr__(self) -> str:
        return f"PacketHandler(transport={self.default_transport})"
