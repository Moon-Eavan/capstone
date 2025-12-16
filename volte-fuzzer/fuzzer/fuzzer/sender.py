"""
SIP 퍼징용 네트워크 송신기 (응답 수신 지원).

사용 예:
    from fuzzer.sender import send_messages, send_messages_with_response

    # 기존 방식 (응답 무시)
    send_messages(messages, dst_ip="10.0.0.1", dst_port=5060, transport="UDP")

    # 응답 수신 방식
    results = send_messages_with_response(messages, dst_ip="10.0.0.1", dst_port=5060)
    for r in results:
        print(f"Sent: {r.request_summary} → Response: {r.response_code}")

UDP 또는 단일 TCP 연결을 통해 순차적으로 메시지를 보내며,
필요 시 전송 사이에 지연을 줄 수 있다.
"""

from __future__ import annotations

import logging
import re
import socket
import time
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional


@dataclass
class SipResponse:
    """SIP 응답 파싱 결과."""
    raw: bytes = b""
    code: int = 0
    reason: str = ""
    headers: Dict[str, str] = field(default_factory=dict)
    body: str = ""

    @property
    def is_success(self) -> bool:
        return 200 <= self.code < 300

    @property
    def is_provisional(self) -> bool:
        return 100 <= self.code < 200

    @property
    def is_error(self) -> bool:
        return self.code >= 400

    @property
    def is_auth_required(self) -> bool:
        return self.code == 401 or self.code == 407


@dataclass
class SendResult:
    """단일 메시지 송수신 결과."""
    message_index: int
    request_method: str
    request_summary: str
    sent_bytes: int
    sent_time: float
    response: Optional[SipResponse] = None
    response_time: Optional[float] = None
    error: Optional[str] = None

    @property
    def response_code(self) -> str:
        if self.error:
            return f"ERROR: {self.error}"
        if self.response is None:
            return "TIMEOUT"
        return f"{self.response.code} {self.response.reason}"

    @property
    def rtt_ms(self) -> Optional[float]:
        if self.response_time and self.sent_time:
            return (self.response_time - self.sent_time) * 1000
        return None


def parse_sip_response(data: bytes) -> SipResponse:
    """SIP 응답 메시지 파싱."""
    response = SipResponse(raw=data)

    try:
        text = data.decode("utf-8", errors="ignore")
        lines = text.split("\r\n")

        if not lines:
            return response

        # 상태 라인 파싱: SIP/2.0 200 OK
        status_match = re.match(r"SIP/2\.0\s+(\d+)\s+(.*)", lines[0])
        if status_match:
            response.code = int(status_match.group(1))
            response.reason = status_match.group(2).strip()

        # 헤더 파싱
        header_end = 0
        for i, line in enumerate(lines[1:], 1):
            if not line.strip():
                header_end = i
                break
            if ":" in line:
                key, value = line.split(":", 1)
                response.headers[key.strip()] = value.strip()

        # 바디 추출
        if header_end > 0 and header_end < len(lines) - 1:
            response.body = "\r\n".join(lines[header_end + 1:])

    except Exception as e:
        logging.debug("Failed to parse SIP response: %s", e)

    return response


def extract_request_info(msg: str) -> tuple[str, str]:
    """요청 메시지에서 메소드와 요약 추출."""
    lines = msg.split("\r\n")
    if not lines:
        return "UNKNOWN", "unknown"

    first_line = lines[0]
    parts = first_line.split()
    if len(parts) >= 2:
        method = parts[0]
        uri = parts[1]
        return method, f"{method} {uri[:50]}..."
    return "UNKNOWN", first_line[:50]


def _create_socket(transport: str) -> socket.socket:
    if transport.upper() == "TCP":
        return socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    return socket.socket(socket.AF_INET, socket.SOCK_DGRAM)


def send_messages(
    messages: Iterable[str],
    dst_ip: str,
    dst_port: int,
    transport: str = "UDP",
    delay_ms: int = 0,
) -> None:
    """
    대상에 SIP 메시지 전송 (응답 무시, 기존 호환).

    Args:
        messages: 전송할 SIP 문자열 이터러블.
        dst_ip: 대상 IP.
        dst_port: 대상 포트.
        transport: UDP 또는 TCP.
        delay_ms: 메시지간 지연(ms).
    """
    transport = transport.upper()
    delay_s = max(delay_ms, 0) / 1000.0
    sock = _create_socket(transport)
    sock.settimeout(3.0)

    try:
        if transport == "TCP":
            sock.connect((dst_ip, dst_port))

        for idx, msg in enumerate(messages, start=1):
            payload = msg.encode("utf-8", errors="ignore")
            if transport == "TCP":
                sock.sendall(payload)
            else:
                sock.sendto(payload, (dst_ip, dst_port))

            logging.info("Sent message %d (%d bytes) via %s", idx, len(payload), transport)
            if delay_s:
                time.sleep(delay_s)
    finally:
        try:
            if transport == "TCP":
                sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        sock.close()


def send_messages_with_response(
    messages: Iterable[str],
    dst_ip: str,
    dst_port: int,
    transport: str = "UDP",
    delay_ms: int = 0,
    response_timeout: float = 2.0,
    collect_all_responses: bool = False,
) -> List[SendResult]:
    """
    대상에 SIP 메시지 전송 및 응답 수신.

    Args:
        messages: 전송할 SIP 문자열 이터러블.
        dst_ip: 대상 IP.
        dst_port: 대상 포트.
        transport: UDP 또는 TCP.
        delay_ms: 메시지간 지연(ms).
        response_timeout: 응답 대기 시간(초).
        collect_all_responses: True면 provisional 응답도 수집.

    Returns:
        SendResult 리스트.
    """
    transport = transport.upper()
    delay_s = max(delay_ms, 0) / 1000.0
    results: List[SendResult] = []

    sock = _create_socket(transport)
    sock.settimeout(response_timeout)

    try:
        if transport == "TCP":
            sock.connect((dst_ip, dst_port))

        for idx, msg in enumerate(messages, start=1):
            method, summary = extract_request_info(msg)
            payload = msg.encode("utf-8", errors="ignore")
            sent_time = time.time()

            result = SendResult(
                message_index=idx,
                request_method=method,
                request_summary=summary,
                sent_bytes=len(payload),
                sent_time=sent_time,
            )

            try:
                if transport == "TCP":
                    sock.sendall(payload)
                else:
                    sock.sendto(payload, (dst_ip, dst_port))

                logging.info("Sent message %d (%d bytes) via %s", idx, len(payload), transport)

                # 응답 수신 시도
                try:
                    if transport == "TCP":
                        response_data = sock.recv(65535)
                    else:
                        response_data, _ = sock.recvfrom(65535)

                    result.response_time = time.time()
                    result.response = parse_sip_response(response_data)

                    logging.info(
                        "  → Response: %d %s (RTT: %.1fms)",
                        result.response.code,
                        result.response.reason,
                        result.rtt_ms or 0,
                    )

                    # Provisional 응답 후 최종 응답 대기
                    if collect_all_responses and result.response.is_provisional:
                        try:
                            if transport == "TCP":
                                final_data = sock.recv(65535)
                            else:
                                final_data, _ = sock.recvfrom(65535)
                            result.response = parse_sip_response(final_data)
                            result.response_time = time.time()
                            logging.info(
                                "  → Final: %d %s",
                                result.response.code,
                                result.response.reason,
                            )
                        except socket.timeout:
                            pass

                except socket.timeout:
                    logging.info("  → No response (timeout)")

            except Exception as e:
                result.error = str(e)
                logging.error("  → Error: %s", e)

            results.append(result)

            if delay_s:
                time.sleep(delay_s)

    finally:
        try:
            if transport == "TCP":
                sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        sock.close()

    return results


@dataclass
class ResponseStats:
    """응답 통계."""
    total_sent: int = 0
    total_responses: int = 0
    total_timeouts: int = 0
    total_errors: int = 0
    response_codes: Dict[int, int] = field(default_factory=dict)
    avg_rtt_ms: float = 0.0

    @classmethod
    def from_results(cls, results: List[SendResult]) -> "ResponseStats":
        stats = cls()
        stats.total_sent = len(results)

        rtts = []
        for r in results:
            if r.error:
                stats.total_errors += 1
            elif r.response is None:
                stats.total_timeouts += 1
            else:
                stats.total_responses += 1
                code = r.response.code
                stats.response_codes[code] = stats.response_codes.get(code, 0) + 1
                if r.rtt_ms:
                    rtts.append(r.rtt_ms)

        if rtts:
            stats.avg_rtt_ms = sum(rtts) / len(rtts)

        return stats

    def report(self) -> str:
        lines = [
            "=== Response Statistics ===",
            f"Total Sent: {self.total_sent}",
            f"Responses: {self.total_responses}",
            f"Timeouts: {self.total_timeouts}",
            f"Errors: {self.total_errors}",
            f"Avg RTT: {self.avg_rtt_ms:.1f}ms",
            "Response Codes:",
        ]
        for code, count in sorted(self.response_codes.items()):
            lines.append(f"  {code}: {count}")
        return "\n".join(lines)
