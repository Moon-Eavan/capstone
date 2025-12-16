"""
CLI 유틸리티 함수.

헤더 처리, 패킷 출력, 응답 상세 출력, 시나리오 검증 등
다양한 헬퍼 함수를 제공.
"""

from __future__ import annotations

import logging
from typing import Any


def strip_header(msg: str, header_name: str) -> str:
    """
    SIP 메시지에서 특정 헤더 제거.

    Args:
        msg: SIP 메시지 문자열
        header_name: 제거할 헤더 이름

    Returns:
        헤더가 제거된 메시지
    """
    lines = msg.split("\r\n")
    filtered = [
        line for line in lines
        if not line.lower().startswith(header_name.lower() + ":")
    ]
    return "\r\n".join(filtered)


def print_packet_hex(msg: str, header_filter: str | None = None) -> None:
    """
    패킷 hex dump 출력.

    Args:
        msg: SIP 메시지 문자열
        header_filter: 특정 헤더만 출력할 경우 헤더 이름
    """
    print("=" * 60)
    print("PACKET DUMP")
    print("=" * 60)
    print(msg)
    print("-" * 60)

    if header_filter:
        for line in msg.split("\r\n"):
            if line.lower().startswith(header_filter.lower() + ":"):
                header_value = line.split(":", 1)[1].strip() if ":" in line else ""
                val_bytes = header_value.encode("utf-8")
                print(f"  {header_filter}: {header_value}")
                print(f"   Hex: {val_bytes.hex(' ')}")
                if len(val_bytes) > 0:
                    print(f"   Last byte: 0x{val_bytes[-1]:02x} ({repr(chr(val_bytes[-1]))})")
                break
    else:
        msg_bytes = msg.encode("utf-8")
        print(f"Total: {len(msg_bytes)} bytes")

    print("=" * 60)
    print()


def print_response_details(results: list[Any]) -> None:
    """
    Dumpipe 응답 상세 출력.

    Args:
        results: DumpipeResult 리스트
    """
    print("\n" + "=" * 60)
    print("RESPONSE DETAILS")
    print("=" * 60)

    for r in results:
        print(f"\n[Message {r.message_index}] -> {r.target_ip}:{r.target_port}")

        if r.error:
            print(f"  Error: {r.error}")
        elif r.response and r.response.code > 0:
            print(f"  Response: {r.response.code} {r.response.reason}")
            if r.rtt_ms:
                print(f"    RTT: {r.rtt_ms:.1f}ms")

            # 주요 헤더 출력
            important_headers = ["From", "To", "Call-ID", "CSeq", "Via", "Warning"]
            for hdr in important_headers:
                if hdr in r.response.headers:
                    print(f"    {hdr}: {r.response.headers[hdr][:60]}...")

            # 바디가 있으면 첫 줄만
            if r.response.body:
                first_line = r.response.body.split("\r\n")[0][:60]
                print(f"    Body: {first_line}...")
        elif r.response_data:
            print(f"  Raw response: {len(r.response_data)} bytes (non-SIP)")
            print(f"    Preview: {r.response_data[:50]}...")
        else:
            print("  No response (timeout)")

    print("=" * 60)


def validate_stateful_scenario(config: dict, verbose: bool = True) -> bool:
    """
    Stateful 시나리오 검증.

    Args:
        config: JSON 시나리오 config
        verbose: True면 상세 출력 (preview용), False면 로깅만

    Returns:
        검증 성공 여부
    """
    errors = []
    warnings = []

    # 필수 필드 확인
    if "state_machine" not in config and "transitions" not in config:
        errors.append("state_machine or transitions required")

    if "execution" not in config:
        errors.append("execution block required")

    # state_machine 검증
    sm = config.get("state_machine", {})
    if sm:
        if "initial" not in sm:
            errors.append("state_machine.initial required")
        if "transitions" not in sm:
            errors.append("state_machine.transitions required")
        else:
            transitions = sm.get("transitions", [])
            for idx, trans in enumerate(transitions):
                if "from" not in trans:
                    errors.append(f"transition[{idx}]: 'from' state required")
                if "to" not in trans:
                    errors.append(f"transition[{idx}]: 'to' state required")
                if "trigger" not in trans:
                    errors.append(f"transition[{idx}]: 'trigger' required")

    # execution 검증
    execution = config.get("execution", {})
    if execution:
        exec_type = execution.get("type")
        if exec_type not in ("sequence", "attack", "exploration", None):
            errors.append(f"invalid execution.type: {exec_type}")

        if exec_type == "sequence":
            steps = execution.get("steps", [])
            if not steps:
                warnings.append("execution.steps is empty")
        elif exec_type == "attack":
            if "attack_type" not in execution:
                warnings.append("attack_type not specified, defaults to race_condition")

    # context 검증 (경고만)
    context = config.get("context", {})
    if not context:
        warnings.append("context not defined, using defaults")

    # 출력
    if verbose:
        for err in errors:
            print(f"  ERROR: {err}")
        for warn in warnings:
            print(f"  WARN: {warn}")
    else:
        for err in errors:
            logging.error("Validation error: %s", err)
        for warn in warnings:
            logging.warning("Validation warning: %s", warn)

    return len(errors) == 0
