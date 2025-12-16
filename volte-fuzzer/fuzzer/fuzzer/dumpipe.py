"""
덤파이프 전송 모듈 - P-CSCF 우회 직접 전송.

P-CSCF의 파싱 단계에서 드랍되는 malformed 패킷을 UE에게 직접 전송하기 위한 모듈.
MSISDN을 기반으로 UE의 실제 IP를 조회하고, P-CSCF를 우회하여 직접 UDP 전송.

사용 예:
    from fuzzer.dumpipe import DumpipeSender

    sender = DumpipeSender()
    sender.send_to_msisdn("222222", malformed_sip_message)

    # 또는 직접 IP 지정
    sender.send_direct("10.20.20.2", 5060, malformed_sip_message)

아키텍처:
    [Fuzzer] ─────────────────────────────────┐
                                              │
    [P-CSCF] ←── BYPASS ─────────────────────┤
                                              │
    [UPF] ─── ogstun2 (10.20.20.0/24) ───────┤
                                              │
                                              ▼
    [UE 10.20.20.x:5060] ◄────────── 직접 UDP 전송
"""

from __future__ import annotations

import logging
import socket
import time
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional

from tools.ue_lookup import UELookup, UEContact, check_ue_route, setup_ue_route
from fuzzer.sender import SipResponse, parse_sip_response


@dataclass
class DumpipeResult:
    """덤파이프 전송 결과."""
    message_index: int
    target_msisdn: str
    target_ip: str
    target_port: int
    sent_bytes: int
    sent_time: float
    success: bool
    error: Optional[str] = None
    response_data: Optional[bytes] = None
    response_time: Optional[float] = None
    response: Optional[SipResponse] = None  # 파싱된 SIP 응답

    @property
    def rtt_ms(self) -> Optional[float]:
        if self.response_time and self.sent_time:
            return (self.response_time - self.sent_time) * 1000
        return None

    @property
    def response_code(self) -> str:
        """응답 코드 문자열 반환."""
        if self.error:
            return f"ERROR: {self.error}"
        if self.response is None:
            return "NO_RESPONSE"
        return f"{self.response.code} {self.response.reason}"


@dataclass
class DumpipeStats:
    """덤파이프 전송 통계."""
    total_sent: int = 0
    total_success: int = 0
    total_failed: int = 0
    total_responses: int = 0
    total_timeouts: int = 0
    targets: Dict[str, int] = field(default_factory=dict)  # msisdn -> count
    errors: Dict[str, int] = field(default_factory=dict)  # error -> count
    response_codes: Dict[int, int] = field(default_factory=dict)  # code -> count
    avg_rtt_ms: float = 0.0

    @classmethod
    def from_results(cls, results: List[DumpipeResult]) -> "DumpipeStats":
        stats = cls()
        stats.total_sent = len(results)
        rtts: List[float] = []

        for r in results:
            if r.success:
                stats.total_success += 1
            else:
                stats.total_failed += 1
                if r.error:
                    stats.errors[r.error] = stats.errors.get(r.error, 0) + 1

            # 응답 통계
            if r.response and r.response.code > 0:
                stats.total_responses += 1
                code = r.response.code
                stats.response_codes[code] = stats.response_codes.get(code, 0) + 1
                if r.rtt_ms:
                    rtts.append(r.rtt_ms)
            elif r.response_data:
                # 파싱 안 된 응답도 카운트
                stats.total_responses += 1
            elif r.success:
                # 전송 성공했지만 응답 없음 = 타임아웃
                stats.total_timeouts += 1

            stats.targets[r.target_msisdn] = stats.targets.get(r.target_msisdn, 0) + 1

        if rtts:
            stats.avg_rtt_ms = sum(rtts) / len(rtts)

        return stats

    def report(self) -> str:
        lines = [
            "=== Dumpipe Statistics ===",
            f"Total Sent: {self.total_sent}",
            f"Success: {self.total_success}",
            f"Failed: {self.total_failed}",
            f"Responses: {self.total_responses}",
            f"Timeouts: {self.total_timeouts}",
        ]

        if self.avg_rtt_ms > 0:
            lines.append(f"Avg RTT: {self.avg_rtt_ms:.1f}ms")

        if self.response_codes:
            lines.append("")
            lines.append("Response Codes:")
            for code, count in sorted(self.response_codes.items()):
                lines.append(f"  {code}: {count}")

        lines.append("")
        lines.append("Targets:")
        for msisdn, count in sorted(self.targets.items()):
            lines.append(f"  {msisdn}: {count}")

        if self.errors:
            lines.append("")
            lines.append("Errors:")
            for error, count in sorted(self.errors.items()):
                lines.append(f"  {error}: {count}")

        return "\n".join(lines)


class DumpipeSender:
    """P-CSCF 우회 직접 전송기."""

    def __init__(
        self,
        ue_lookup: Optional[UELookup] = None,
        default_port: int = 5060,
        timeout: float = 2.0,
        auto_route: bool = True,
    ):
        """
        Args:
            ue_lookup: UE IP 조회 객체 (None이면 자동 생성)
            default_port: 기본 UE SIP 포트
            timeout: 응답 대기 타임아웃 (초)
            auto_route: 라우팅 자동 설정 시도
        """
        self.ue_lookup = ue_lookup or UELookup()
        self.default_port = default_port
        self.timeout = timeout
        self.auto_route = auto_route

        # UE IP 캐시
        self._ue_cache: Dict[str, UEContact] = {}

    def resolve_msisdn(self, msisdn: str) -> Optional[UEContact]:
        """
        MSISDN → UE 연락처 조회 (캐시 사용).

        Args:
            msisdn: MSISDN

        Returns:
            UEContact 또는 None
        """
        if msisdn in self._ue_cache:
            return self._ue_cache[msisdn]

        contact = self.ue_lookup.get_ue_contact(msisdn)
        if contact:
            self._ue_cache[msisdn] = contact
            logging.info("Resolved MSISDN %s → %s:%d", msisdn, contact.contact_ip, contact.contact_port)
        return contact

    def clear_cache(self) -> None:
        """UE 캐시 초기화."""
        self._ue_cache.clear()

    def check_route(self, ue_subnet: str = "10.20.20.0/24") -> bool:
        """
        UE 서브넷 라우팅 확인.

        Args:
            ue_subnet: UE 서브넷

        Returns:
            라우트 존재 여부
        """
        return check_ue_route(ue_subnet)

    def setup_route(self, ue_subnet: str = "10.20.20.0/24", gateway: str = "172.22.0.8") -> bool:
        """
        UE 서브넷 라우팅 설정.

        Args:
            ue_subnet: UE 서브넷
            gateway: UPF IP

        Returns:
            설정 성공 여부
        """
        return setup_ue_route(ue_subnet, gateway)

    def send_direct(
        self,
        ue_ip: str,
        ue_port: int,
        message: str,
        wait_response: bool = False,
    ) -> DumpipeResult:
        """
        UE에게 직접 UDP 전송.

        Args:
            ue_ip: UE IP 주소
            ue_port: UE SIP 포트
            message: SIP 메시지
            wait_response: 응답 대기 여부

        Returns:
            DumpipeResult
        """
        result = DumpipeResult(
            message_index=0,
            target_msisdn="direct",
            target_ip=ue_ip,
            target_port=ue_port,
            sent_bytes=0,
            sent_time=time.time(),
            success=False,
        )

        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(self.timeout)

            # 소켓을 bind하여 고정 포트 사용 (응답 수신용)
            sock.bind(('', 0))  # OS가 가용 포트 할당
            local_ip, local_port = sock.getsockname()

            # 실제 local IP 획득 (0.0.0.0이면 대상으로 연결해서 확인)
            if local_ip == '0.0.0.0':
                temp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                try:
                    temp_sock.connect((ue_ip, ue_port))
                    local_ip = temp_sock.getsockname()[0]
                finally:
                    temp_sock.close()

            # Via 헤더의 IP:port 부분만 교체 (fuzz 파라미터는 유지)
            import re
            via_pattern = r'(Via:\s*SIP/2\.0/UDP\s+)[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+:[0-9]+'
            message = re.sub(via_pattern, rf'\g<1>{local_ip}:{local_port}', message)

            # Contact 헤더의 IP:port 부분도 교체 (응답 수신 주소)
            contact_pattern = r'(Contact:\s*<sip:[^@]+@)[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+:[0-9]+'
            message = re.sub(contact_pattern, rf'\g<1>{local_ip}:{local_port}', message)

            payload = message.encode("utf-8", errors="ignore")
            result.sent_bytes = len(payload)
            result.sent_time = time.time()

            sock.sendto(payload, (ue_ip, ue_port))
            result.success = True

            logging.debug("Sent %d bytes to %s:%d", len(payload), ue_ip, ue_port)

            # 응답 대기
            if wait_response:
                try:
                    response_data, _ = sock.recvfrom(65535)
                    result.response_data = response_data
                    result.response_time = time.time()

                    # SIP 응답 파싱
                    result.response = parse_sip_response(response_data)
                    if result.response.code > 0:
                        logging.debug(
                            "Received %d bytes: %d %s (RTT: %.1fms)",
                            len(response_data),
                            result.response.code,
                            result.response.reason,
                            result.rtt_ms or 0,
                        )
                    else:
                        logging.debug("Received %d bytes (non-SIP)", len(response_data))
                except socket.timeout:
                    logging.debug("No response (timeout)")

        except socket.error as e:
            result.error = f"socket error: {e}"
            logging.error("Send failed: %s", e)
        except Exception as e:
            result.error = str(e)
            logging.error("Unexpected error: %s", e)
        finally:
            if sock:
                sock.close()

        return result

    def send_to_msisdn(
        self,
        msisdn: str,
        message: str,
        wait_response: bool = False,
    ) -> DumpipeResult:
        """
        MSISDN 기반 전송.

        Args:
            msisdn: 대상 MSISDN
            message: SIP 메시지
            wait_response: 응답 대기 여부

        Returns:
            DumpipeResult
        """
        contact = self.resolve_msisdn(msisdn)
        if not contact:
            return DumpipeResult(
                message_index=0,
                target_msisdn=msisdn,
                target_ip="",
                target_port=0,
                sent_bytes=0,
                sent_time=time.time(),
                success=False,
                error=f"MSISDN not found: {msisdn}",
            )

        result = self.send_direct(
            contact.contact_ip,
            contact.contact_port,
            message,
            wait_response=wait_response,
        )
        result.target_msisdn = msisdn
        return result

    def send_messages_dumpipe(
        self,
        messages: Iterable[str],
        msisdn: Optional[str] = None,
        ue_ip: Optional[str] = None,
        ue_port: Optional[int] = None,
        delay_ms: int = 0,
        wait_response: bool = False,
    ) -> List[DumpipeResult]:
        """
        복수 메시지 덤파이프 전송.

        Args:
            messages: SIP 메시지 이터러블
            msisdn: 대상 MSISDN (ue_ip 미지정 시)
            ue_ip: UE IP 직접 지정
            ue_port: UE 포트 직접 지정
            delay_ms: 메시지간 지연 (ms)
            wait_response: 응답 대기 여부

        Returns:
            DumpipeResult 리스트
        """
        results: List[DumpipeResult] = []
        delay_s = max(delay_ms, 0) / 1000.0

        # 대상 결정
        target_ip = ue_ip
        target_port = ue_port or self.default_port
        target_msisdn = msisdn or "direct"

        if not target_ip:
            if not msisdn:
                raise ValueError("Either msisdn or ue_ip must be provided")
            contact = self.resolve_msisdn(msisdn)
            if not contact:
                raise ValueError(f"MSISDN not found: {msisdn}")
            target_ip = contact.contact_ip
            target_port = contact.contact_port

        # 라우팅 확인
        if self.auto_route and not self.check_route():
            logging.warning("UE route not found. Attempting to set up...")
            if not self.setup_route():
                logging.warning("Route setup failed. Packets may not reach UE.")

        logging.info("Dumpipe target: %s (%s:%d)", target_msisdn, target_ip, target_port)

        # 전송
        for idx, msg in enumerate(messages, start=1):
            result = self.send_direct(
                target_ip,
                target_port,
                msg,
                wait_response=wait_response,
            )
            result.message_index = idx
            result.target_msisdn = target_msisdn
            results.append(result)

            if result.success:
                logging.info(
                    "[%d] Sent %d bytes to %s:%d (dumpipe)",
                    idx, result.sent_bytes, target_ip, target_port
                )
            else:
                logging.error("[%d] Failed: %s", idx, result.error)

            if delay_s and idx < len(list(messages)):
                time.sleep(delay_s)

        return results


def run_dumpipe_fuzz(
    config: dict,
    msisdn: Optional[str] = None,
    ue_ip: Optional[str] = None,
    ue_port: Optional[int] = None,
) -> DumpipeStats:
    """
    덤파이프 모드 퍼징 실행.

    Args:
        config: 퍼징 설정 (generate_messages에 전달)
        msisdn: 대상 MSISDN
        ue_ip: UE IP 직접 지정
        ue_port: UE 포트 직접 지정

    Returns:
        DumpipeStats
    """
    from fuzzer.generator import generate_messages

    messages = generate_messages(config)
    sender = DumpipeSender()

    # config에서 설정 추출
    delay_ms = config.get("delay_ms", 0)
    wait_response = config.get("wait_response", False)

    # MSISDN을 config에서도 가져올 수 있음
    if not msisdn and not ue_ip:
        base_params = config.get("base_params", {})
        msisdn = base_params.get("msisdn") or base_params.get("to_user")

    results = sender.send_messages_dumpipe(
        messages,
        msisdn=msisdn,
        ue_ip=ue_ip,
        ue_port=ue_port,
        delay_ms=delay_ms,
        wait_response=wait_response,
    )

    return DumpipeStats.from_results(results)
