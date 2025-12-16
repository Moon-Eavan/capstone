"""
실시간 SIP 트래픽 스니퍼.

Docker 브릿지 네트워크에서 SIP 패킷을 실시간 감지하고,
메서드별 콜백을 통해 상태기반 퍼징과 연동.

사용 예:
    from monitor.sip_sniffer import SipSniffer

    sniffer = SipSniffer(interface="br-volte")

    # REGISTER 감지 시 콜백
    @sniffer.on_method("REGISTER")
    def handle_register(event):
        print(f"REGISTER from {event.source_addr}")
        # 타이밍 맞춰 공격 수행

    sniffer.start()
    # ... 작업 수행 ...
    sniffer.stop()

요구사항:
    - scapy 설치: pip install scapy
    - root 권한 (패킷 캡처용)
"""

from __future__ import annotations

import logging
import re
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable, Dict, List, Optional, Set, Tuple, Any

# scapy 임포트 (선택적)
try:
    from scapy.all import AsyncSniffer, UDP, IP, Raw, conf
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    AsyncSniffer = None

# SipEvent 정의 (순환 import 방지를 위해 자체 정의)
# fuzzer.handlers.event_dispatcher를 import하면 순환 import 발생
@dataclass
class SipEvent:
    """SIP 이벤트."""
    event_type: str
    method: str = ""
    response_code: int = 0
    reason: str = ""
    headers: Dict[str, str] = field(default_factory=dict)
    body: str = ""
    raw: bytes = b""
    timestamp: float = 0.0
    source_addr: tuple = ("", 0)
    dest_addr: tuple = ("", 0)

    @property
    def is_request(self) -> bool:
        return self.event_type == "request"

    @property
    def is_response(self) -> bool:
        return self.event_type == "response"


# 콜백 타입 정의
SipCallback = Callable[[SipEvent], None]


@dataclass
class SnifferStats:
    """스니퍼 통계."""
    packets_total: int = 0
    packets_sip: int = 0
    requests_count: int = 0
    responses_count: int = 0
    callbacks_triggered: int = 0
    start_time: Optional[datetime] = None
    methods_seen: Dict[str, int] = field(default_factory=dict)


class SipSniffer:
    """
    실시간 SIP 트래픽 스니퍼.

    Docker 브릿지 인터페이스에서 SIP 패킷을 스니핑하고,
    등록된 콜백을 통해 이벤트 기반 처리 수행.
    """

    DEFAULT_INTERFACE = "br-volte"
    DEFAULT_PORT = 5060
    SIP_PORTS = {4060, 5060, 6060}  # I-CSCF, P-CSCF, S-CSCF

    def __init__(
        self,
        interface: str = DEFAULT_INTERFACE,
        ports: Optional[Set[int]] = None,
        filter_src_ip: Optional[str] = None,
        filter_dst_ip: Optional[str] = None,
        promisc: bool = True,
    ):
        """
        Args:
            interface: 스니핑 인터페이스 (기본: br-volte)
            ports: 감시할 SIP 포트들 (기본: 4060, 5060, 6060)
            filter_src_ip: 특정 소스 IP만 필터링
            filter_dst_ip: 특정 대상 IP만 필터링
            promisc: 프로미스큐어스 모드 사용
        """
        if not SCAPY_AVAILABLE:
            raise RuntimeError(
                "scapy not installed. Install with: pip install scapy"
            )

        self.interface = interface
        self.ports = ports or self.SIP_PORTS
        self.filter_src_ip = filter_src_ip
        self.filter_dst_ip = filter_dst_ip
        self.promisc = promisc

        # 콜백 저장소
        self._method_handlers: Dict[str, List[SipCallback]] = {}
        self._response_handlers: Dict[int, List[SipCallback]] = {}
        self._catch_all_handlers: List[SipCallback] = []

        # 상태
        self._sniffer: Optional[AsyncSniffer] = None
        self._running = False
        self._stats = SnifferStats()
        self._lock = threading.Lock()

        # 로깅
        self._logger = logging.getLogger(__name__)

    def _build_bpf_filter(self) -> str:
        """BPF 필터 표현식 생성."""
        port_filter = " or ".join(f"port {p}" for p in self.ports)
        filters = [f"udp and ({port_filter})"]

        if self.filter_src_ip:
            filters.append(f"src host {self.filter_src_ip}")
        if self.filter_dst_ip:
            filters.append(f"dst host {self.filter_dst_ip}")

        return " and ".join(filters)

    def on_method(self, method: str) -> Callable[[SipCallback], SipCallback]:
        """
        특정 SIP 메서드 감지 시 콜백 등록 (데코레이터).

        Args:
            method: SIP 메서드 (REGISTER, INVITE, BYE, etc.)

        Example:
            @sniffer.on_method("REGISTER")
            def handle_register(event):
                print(f"REGISTER detected from {event.source_addr}")
        """
        method = method.upper()

        def decorator(func: SipCallback) -> SipCallback:
            if method not in self._method_handlers:
                self._method_handlers[method] = []
            self._method_handlers[method].append(func)
            self._logger.debug("Registered handler for method: %s", method)
            return func

        return decorator

    def add_method_handler(self, method: str, handler: SipCallback) -> "SipSniffer":
        """
        메서드 핸들러 추가 (비데코레이터 방식).

        Args:
            method: SIP 메서드
            handler: 콜백 함수

        Returns:
            self (체이닝용)
        """
        method = method.upper()
        if method not in self._method_handlers:
            self._method_handlers[method] = []
        self._method_handlers[method].append(handler)
        return self

    def on_response(self, code: int) -> Callable[[SipCallback], SipCallback]:
        """
        특정 응답 코드 감지 시 콜백 등록 (데코레이터).

        Args:
            code: SIP 응답 코드 (200, 401, 486, etc.)
        """
        def decorator(func: SipCallback) -> SipCallback:
            if code not in self._response_handlers:
                self._response_handlers[code] = []
            self._response_handlers[code].append(func)
            return func

        return decorator

    def add_response_handler(self, code: int, handler: SipCallback) -> "SipSniffer":
        """응답 코드 핸들러 추가."""
        if code not in self._response_handlers:
            self._response_handlers[code] = []
        self._response_handlers[code].append(handler)
        return self

    def on_any(self, handler: SipCallback) -> "SipSniffer":
        """모든 SIP 패킷에 대한 핸들러 등록."""
        self._catch_all_handlers.append(handler)
        return self

    def start(self) -> bool:
        """스니핑 시작."""
        if self._running:
            self._logger.warning("Sniffer already running")
            return True

        try:
            bpf_filter = self._build_bpf_filter()
            self._logger.info(
                "Starting SIP sniffer on %s (filter: %s)",
                self.interface,
                bpf_filter,
            )

            # scapy 경고 억제
            conf.verb = 0

            self._sniffer = AsyncSniffer(
                iface=self.interface,
                filter=bpf_filter,
                prn=self._handle_packet,
                store=False,
                promisc=self.promisc,
            )

            self._sniffer.start()
            self._running = True
            self._stats.start_time = datetime.now()

            self._logger.info("SIP sniffer started on interface: %s", self.interface)
            return True

        except PermissionError:
            self._logger.error(
                "Permission denied. Run with sudo or grant cap_net_raw:\n"
                "  sudo setcap cap_net_raw+ep $(which python3)"
            )
            return False
        except Exception as e:
            self._logger.error("Failed to start sniffer: %s", e)
            return False

    def stop(self) -> SnifferStats:
        """스니핑 중지."""
        if not self._running:
            return self._stats

        self._running = False

        if self._sniffer:
            try:
                self._sniffer.stop()
            except Exception as e:
                self._logger.debug("Error stopping sniffer: %s", e)
            self._sniffer = None

        self._logger.info(
            "SIP sniffer stopped. Stats: %d SIP packets, %d callbacks triggered",
            self._stats.packets_sip,
            self._stats.callbacks_triggered,
        )

        return self._stats

    def _handle_packet(self, packet: Any) -> None:
        """패킷 처리 콜백."""
        with self._lock:
            self._stats.packets_total += 1
            pkt_num = self._stats.packets_total

        try:
            # UDP 페이로드 추출
            if not packet.haslayer(UDP) or not packet.haslayer(Raw):
                self._logger.debug("[%d] No UDP/Raw layer", pkt_num)
                return

            # 소스/대상 정보 추출
            src_ip = packet[IP].src if packet.haslayer(IP) else "?"
            dst_ip = packet[IP].dst if packet.haslayer(IP) else "?"
            src_port = packet[UDP].sport if packet.haslayer(UDP) else 0
            dst_port = packet[UDP].dport if packet.haslayer(UDP) else 0

            payload = bytes(packet[Raw].load)
            if not payload:
                return

            # 첫 줄 추출 (SIP 메시지 타입 확인용)
            first_line = payload[:100].decode("utf-8", errors="ignore").split("\r\n")[0]

            # 모든 패킷의 첫 줄 로깅
            self._logger.info(
                "[%d] %s:%d → %s:%d | %s",
                pkt_num, src_ip, src_port, dst_ip, dst_port,
                first_line[:60]
            )

            # SIP 메시지인지 확인
            if not self._is_sip_message(payload):
                self._logger.debug("[%d] Not SIP message", pkt_num)
                return

            with self._lock:
                self._stats.packets_sip += 1

            # SipEvent 파싱
            event = self._parse_sip_packet(packet, payload)
            if not event:
                self._logger.warning("[%d] Failed to parse SIP packet", pkt_num)
                return

            # 통계 업데이트 및 SIP 패킷 로깅
            with self._lock:
                if event.is_request:
                    self._stats.requests_count += 1
                    method = event.method
                    self._stats.methods_seen[method] = self._stats.methods_seen.get(method, 0) + 1
                    via = event.headers.get("Via", "")[:80]
                    self._logger.info(
                        "📨 [%d] SIP Request: %s from %s:%d → %s:%d | Via: %s",
                        pkt_num, method,
                        event.source_addr[0], event.source_addr[1],
                        event.dest_addr[0], event.dest_addr[1],
                        via,
                    )
                else:
                    self._stats.responses_count += 1
                    self._logger.info(
                        "📩 [%d] SIP Response: %d %s from %s:%d",
                        pkt_num, event.response_code, event.reason,
                        event.source_addr[0], event.source_addr[1],
                    )

            # 핸들러 호출
            self._dispatch_event(event)

        except Exception as e:
            self._logger.warning("Error processing packet: %s", e)

    def _is_sip_message(self, payload: bytes) -> bool:
        """SIP 메시지인지 확인."""
        try:
            # SIP 요청: METHOD sip:... SIP/2.0
            # SIP 응답: SIP/2.0 CODE REASON
            # 첫 줄 전체를 확인 (URI가 길 수 있음)
            first_line = payload[:500].decode("utf-8", errors="ignore").split("\r\n")[0]
            return "SIP/2.0" in first_line
        except Exception:
            return False

    def _parse_sip_packet(self, packet: Any, payload: bytes) -> Optional[SipEvent]:
        """패킷을 SipEvent로 파싱."""
        try:
            text = payload.decode("utf-8", errors="ignore")
            lines = text.split("\r\n")

            if not lines:
                return None

            first_line = lines[0].strip()

            # 소스/대상 주소
            src_ip = packet[IP].src if packet.haslayer(IP) else ""
            dst_ip = packet[IP].dst if packet.haslayer(IP) else ""
            src_port = packet[UDP].sport if packet.haslayer(UDP) else 0
            dst_port = packet[UDP].dport if packet.haslayer(UDP) else 0

            # 응답인지 확인: SIP/2.0 200 OK
            if first_line.startswith("SIP/2.0"):
                match = re.match(r"SIP/2\.0\s+(\d+)\s*(.*)", first_line)
                if match:
                    return SipEvent(
                        event_type="response",
                        response_code=int(match.group(1)),
                        reason=match.group(2).strip(),
                        headers=self._parse_headers(lines[1:]),
                        body=self._extract_body(text),
                        raw=payload,
                        timestamp=time.time(),
                        source_addr=(src_ip, src_port),
                        dest_addr=(dst_ip, dst_port),
                    )
            else:
                # 요청: METHOD sip:uri SIP/2.0
                match = re.match(r"(\w+)\s+\S+\s+SIP/2\.0", first_line)
                if match:
                    return SipEvent(
                        event_type="request",
                        method=match.group(1).upper(),
                        headers=self._parse_headers(lines[1:]),
                        body=self._extract_body(text),
                        raw=payload,
                        timestamp=time.time(),
                        source_addr=(src_ip, src_port),
                        dest_addr=(dst_ip, dst_port),
                    )

        except Exception as e:
            self._logger.debug("Failed to parse SIP message: %s", e)

        return None

    def _parse_headers(self, lines: List[str]) -> Dict[str, str]:
        """헤더 파싱."""
        headers = {}
        for line in lines:
            if not line.strip():
                break
            if ":" in line:
                key, value = line.split(":", 1)
                headers[key.strip()] = value.strip()
        return headers

    def _extract_body(self, text: str) -> str:
        """바디 추출 (빈 줄 이후)."""
        parts = text.split("\r\n\r\n", 1)
        return parts[1] if len(parts) > 1 else ""

    def _dispatch_event(self, event: SipEvent) -> None:
        """이벤트를 등록된 핸들러로 디스패치."""
        handlers_called = 0

        # 디버그: 등록된 핸들러 확인
        self._logger.debug(
            "Dispatch: method=%s, registered_methods=%s, registered_codes=%s",
            event.method if event.is_request else f"response:{event.response_code}",
            list(self._method_handlers.keys()),
            list(self._response_handlers.keys()),
        )

        # 메서드 핸들러
        if event.is_request and event.method in self._method_handlers:
            self._logger.info("🎯 Found %d handler(s) for method: %s", len(self._method_handlers[event.method]), event.method)
            for handler in self._method_handlers[event.method]:
                try:
                    handler(event)
                    handlers_called += 1
                except Exception as e:
                    self._logger.error("Handler error for %s: %s", event.method, e)
        elif event.is_request:
            self._logger.debug("No handler registered for method: %s", event.method)

        # 응답 코드 핸들러
        if event.is_response and event.response_code in self._response_handlers:
            self._logger.info("🎯 Found %d handler(s) for response code: %d", len(self._response_handlers[event.response_code]), event.response_code)
            for handler in self._response_handlers[event.response_code]:
                try:
                    handler(event)
                    handlers_called += 1
                except Exception as e:
                    self._logger.error("Handler error for %d: %s", event.response_code, e)

        # catch-all 핸들러
        for handler in self._catch_all_handlers:
            try:
                handler(event)
                handlers_called += 1
            except Exception as e:
                self._logger.error("Catch-all handler error: %s", e)

        with self._lock:
            self._stats.callbacks_triggered += handlers_called

        if handlers_called > 0:
            self._logger.info("✅ Called %d handler(s) for event", handlers_called)
        else:
            self._logger.debug("No handlers called for this event")

    def is_running(self) -> bool:
        """실행 중인지 확인."""
        return self._running

    def get_stats(self) -> SnifferStats:
        """통계 반환."""
        return self._stats

    def report(self) -> str:
        """리포트 생성."""
        stats = self._stats
        duration = 0.0
        if stats.start_time:
            duration = (datetime.now() - stats.start_time).total_seconds()

        lines = [
            "=== SIP Sniffer Report ===",
            f"Interface: {self.interface}",
            f"Status: {'Running' if self._running else 'Stopped'}",
            f"Duration: {duration:.1f}s",
            f"Total packets: {stats.packets_total}",
            f"SIP packets: {stats.packets_sip}",
            f"  - Requests: {stats.requests_count}",
            f"  - Responses: {stats.responses_count}",
            f"Callbacks triggered: {stats.callbacks_triggered}",
        ]

        if stats.methods_seen:
            lines.append("Methods seen:")
            for method, count in sorted(stats.methods_seen.items()):
                lines.append(f"  - {method}: {count}")

        return "\n".join(lines)


def is_scapy_available() -> bool:
    """scapy 사용 가능 여부 확인."""
    return SCAPY_AVAILABLE


def check_sniff_permission(interface: str = "br-volte") -> Tuple[bool, str]:
    """
    스니핑 권한 확인.

    Returns:
        (가능 여부, 메시지)
    """
    if not SCAPY_AVAILABLE:
        return False, "scapy not installed. Run: pip install scapy"

    try:
        from scapy.all import sniff
        # 짧은 테스트 스니핑
        sniff(iface=interface, count=1, timeout=1, store=False)
        return True, "Permission OK"
    except PermissionError:
        return False, (
            "Permission denied. Solutions:\n"
            "  1. Run with sudo\n"
            "  2. Grant capability: sudo setcap cap_net_raw+ep $(which python3)\n"
            "  3. On macOS: Run from root or use Wireshark ChmodBPF"
        )
    except Exception as e:
        return False, f"Error: {e}"
