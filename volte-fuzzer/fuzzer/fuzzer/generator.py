"""
SIP 메시지 생성 및 퍼징 유틸리티.

빠른 사용 예:
    from fuzzer.generator import generate_messages
    cfg = json.load(open("scenario.json"))
    messages = generate_messages(cfg)

제너레이터는 REGISTER/INVITE 템플릿에 branch/Call-ID/tag를 채우고
시나리오 JSON에 정의된 헤더/SDP 변경을 적용한다.
"""

from __future__ import annotations

import copy
import re
import secrets
import uuid
from typing import Dict, Iterable, Tuple

from .templates import (
    ACK_TEMPLATE,
    BYE_TEMPLATE,
    CANCEL_TEMPLATE,
    INFO_TEMPLATE,
    INVITE_TEMPLATE,
    MESSAGE_TEMPLATE,
    NOTIFY_TEMPLATE,
    OPTIONS_TEMPLATE,
    PRACK_TEMPLATE,
    PUBLISH_TEMPLATE,
    REFER_TEMPLATE,
    REGISTER_TEMPLATE,
    RESPONSE_200_OK_SIMPLE_TEMPLATE,
    SUBSCRIBE_TEMPLATE,
    UPDATE_TEMPLATE,
)


def _split_message(msg: str) -> Tuple[str, str]:
    """SIP 메시지를 헤더 블록과 바디로 분리."""
    if "\r\n\r\n" in msg:
        headers, body = msg.split("\r\n\r\n", 1)
    else:
        headers, body = msg, ""
    return headers, body


def _with_body(msg: str, body: str) -> str:
    """바디를 교체/추가하고 Content-Length 재계산."""
    headers, _ = _split_message(msg)
    body = body or ""
    content_len = len(body.encode("utf-8"))

    updated_headers = []
    found = False
    for line in headers.split("\r\n"):
        if line.lower().startswith("content-length:"):
            updated_headers.append(f"Content-Length: {content_len}")
            found = True
        elif line.strip():
            updated_headers.append(line)
    if not found:
        updated_headers.append(f"Content-Length: {content_len}")

    return "\r\n".join(updated_headers) + "\r\n\r\n" + body


def _rand_hex(length: int) -> str:
    size = max(1, int(length))
    alphabet = "0123456789abcdef"
    return "".join(secrets.choice(alphabet) for _ in range(size))


def _fill_random_token(value) -> str:
    """헤더 값에 포함된 {random} 또는 {random:N} 토큰을 랜덤 hex로 치환."""
    if not isinstance(value, str):
        return str(value)

    pattern = re.compile(r"{random(?::(\d+))?}")

    def repl(match: re.Match) -> str:
        length = int(match.group(1)) if match.group(1) else 8
        return _rand_hex(length)

    return pattern.sub(repl, value)


def _fill_hex_token(value: str) -> str:
    """
    헤더 값에 포함된 {hex:XX} 또는 {raw:XX} 토큰을 실제 바이트로 치환.

    CVE-2025-20727 같은 취약점 트리거를 위해 정확한 바이트 전송 필요.
    예: {hex:5c} → 백슬래시 1개 (0x5C)
        {hex:5c5c} → 백슬래시 2개 (0x5C 0x5C)
        {raw:0d0a} → CRLF (0x0D 0x0A)
    """
    if not isinstance(value, str):
        return str(value)

    pattern = re.compile(r"\{(?:hex|raw):([0-9a-fA-F]+)\}")

    def repl(match: re.Match) -> str:
        hex_str = match.group(1)
        try:
            return bytes.fromhex(hex_str).decode("latin-1")
        except ValueError:
            return match.group(0)  # 변환 실패 시 원본 유지

    return pattern.sub(repl, value)


def _default_sdp(from_user: str, origin_ip: str = "172.22.0.16", rtp_port: int = 49544) -> str:
    """VoLTE SDP body 생성. AMR-WB 코덱 및 QoS preconditions 포함."""
    return (
        "v=0\r\n"
        f"o=rue 3462 3462 IN IP4 {origin_ip}\r\n"
        "s=-\r\n"
        "b=AS:41\r\n"
        "b=RR:1537\r\n"
        "b=RS:512\r\n"
        "t=0 0\r\n"
        f"m=audio {rtp_port} RTP/AVP 107 106 105 104 101 102\r\n"
        f"c=IN IP4 {origin_ip}\r\n"
        "b=AS:41\r\n"
        "b=RR:1537\r\n"
        "b=RS:512\r\n"
        "a=rtpmap:107 AMR-WB/16000\r\n"
        "a=fmtp:107 mode-change-capability=2;max-red=0\r\n"
        "a=rtpmap:106 AMR-WB/16000\r\n"
        "a=fmtp:106 octet-align=1;mode-change-capability=2;max-red=0\r\n"
        "a=rtpmap:105 AMR/8000\r\n"
        "a=fmtp:105 mode-change-capability=2;max-red=0\r\n"
        "a=rtpmap:104 AMR/8000\r\n"
        "a=fmtp:104 octet-align=1;mode-change-capability=2;max-red=0\r\n"
        "a=rtpmap:101 telephone-event/16000\r\n"
        "a=fmtp:101 0-15\r\n"
        "a=rtpmap:102 telephone-event/8000\r\n"
        "a=fmtp:102 0-15\r\n"
        "a=curr:qos local none\r\n"
        "a=curr:qos remote none\r\n"
        "a=des:qos mandatory local sendrecv\r\n"
        "a=des:qos optional remote sendrecv\r\n"
        "a=sendrecv\r\n"
        f"a=rtcp:{rtp_port + 1}\r\n"
        "a=ptime:20\r\n"
        "a=maxptime:240\r\n"
    )


def build_base_message(cfg: Dict) -> str:
    """
    템플릿과 cfg["base_params"]로 기본 SIP 메시지 생성.

    Returns:
        기본 SIP 메시지 문자열.
    """
    msg_type = str(cfg.get("type", "REGISTER")).upper()
    transport = str(cfg.get("transport", "UDP")).upper()
    base_params = dict(cfg.get("base_params", {}))

    domain = base_params.setdefault("domain", "ims.mnc001.mcc001.3gppnetwork.org")
    base_params.setdefault("pcscf_host", cfg.get("dst_ip", "127.0.0.1"))
    base_params.setdefault("pcscf_port", cfg.get("dst_port", 5060))
    base_params.setdefault("user", base_params.get("msisdn", "1001"))
    base_params.setdefault("from_user", base_params.get("user"))
    base_params.setdefault("msisdn", base_params.get("user"))
    base_params.setdefault("contact_host", base_params["pcscf_host"])
    base_params.setdefault("contact_port", base_params["pcscf_port"])
    base_params["transport"] = transport
    base_params["transport_lower"] = transport.lower()

    base_params.setdefault("branch", f"z9hG4bK{uuid.uuid4().hex[:8]}")
    base_params.setdefault("call_id", f"{uuid.uuid4().hex}@fuzzer")
    base_params.setdefault("from_tag", uuid.uuid4().hex[:8])
    base_params.setdefault("cseq", 1)

    if msg_type == "INVITE":
        # VoLTE INVITE 필수 헤더 기본값 설정
        # Route: Service-Route 기반, 빈 문자열이면 헤더 자체를 생략
        route_value = base_params.get("route", "")
        if route_value:
            base_params["route"] = f"Route: {route_value}\r\n"
        else:
            base_params["route"] = ""

        # VoLTE 관련 파라미터 설정
        # from_domain은 domain에서 ;user=phone 제거한 값
        raw_domain = base_params.get("domain", "ims.mnc001.mcc001.3gppnetwork.org")
        base_params["from_domain"] = raw_domain.split(";")[0]  # ;user=phone 제거

        # UE IP/Port 설정 (단말 주소)
        base_params.setdefault("ue_ip", "10.20.20.2")
        base_params.setdefault("ue_port", 31800)
        base_params.setdefault("ue_alias_port", 31100)

        # IMEI (단말 식별자) - 기본값 또는 설정값 사용
        base_params.setdefault("imei", "86838903-875492-0")

        # Cell ID (기지국 식별자)
        base_params.setdefault("cell_id", "0010100010019B01")

        # 세션 타이머
        base_params.setdefault("session_expires", 1800)  # 30분
        base_params.setdefault("min_se", 90)  # 최소 세션 만료 시간

        # SDP 미디어 IP (VoLTE에서는 보통 별도 IP)
        origin_ip = base_params.get("media_ip", "172.22.0.16")
        rtp_port = base_params.get("rtp_port", 49544)
        sdp_body = base_params.get("sdp_body") or _default_sdp(base_params["from_user"], origin_ip, rtp_port)
        base_params["sdp_body"] = sdp_body
        base_params["content_length"] = len(sdp_body.encode("utf-8"))
        template = INVITE_TEMPLATE
    elif msg_type == "MESSAGE":
        # SIP MESSAGE (SMS over IMS, Instant Messaging)
        message_body = base_params.get("message_body", "")
        base_params["message_body"] = message_body
        base_params["content_length"] = len(message_body.encode("utf-8"))
        template = MESSAGE_TEMPLATE
    elif msg_type == "OPTIONS":
        base_params.setdefault("ue_ip", cfg.get("ue_ip", "10.20.20.2"))
        base_params.setdefault("ue_port", cfg.get("ue_port", 5060))
        base_params.setdefault("from_user", base_params.get("from_user", "pcscf-probe"))
        base_params.setdefault("probe_id", base_params.get("probe_id", uuid.uuid4().hex[:8]))
        template = OPTIONS_TEMPLATE

    # =========================================================================
    # IMS → UE 방향 메서드
    # =========================================================================
    elif msg_type == "NOTIFY":
        # RFC 3265/6665: 구독 정보 변경 알림
        base_params.setdefault("event_type", "reg")
        base_params.setdefault("subscription_state", "active;expires=3600")
        base_params.setdefault("content_type", "application/reginfo+xml")
        # to_tag: 다이얼로그 내 NOTIFY는 To 태그 필요
        to_tag = base_params.get("to_tag", "")
        base_params["to_tag"] = f";tag={to_tag}" if to_tag else ""
        notify_body = base_params.get("notify_body", "")
        base_params["notify_body"] = notify_body
        base_params["content_length"] = len(notify_body.encode("utf-8"))
        template = NOTIFY_TEMPLATE

    # =========================================================================
    # 양방향 메서드 (UE ↔ IMS ↔ UE)
    # =========================================================================
    elif msg_type == "SUBSCRIBE":
        # RFC 3265/6665: 이벤트 구독 요청
        base_params.setdefault("event_type", "reg")
        base_params.setdefault("expires", 3600)
        base_params.setdefault("accept", "application/reginfo+xml")
        template = SUBSCRIBE_TEMPLATE

    elif msg_type == "PRACK":
        # RFC 3262: 1xx 임시 응답 확인
        # RAck: {rseq} {cseq} {method}
        base_params.setdefault("rseq", 1)
        base_params.setdefault("rack_cseq", 1)
        base_params.setdefault("rack_method", "INVITE")
        # to_tag: 다이얼로그 내 PRACK
        to_tag = base_params.get("to_tag", "")
        base_params["to_tag"] = f";tag={to_tag}" if to_tag else ""
        # PRACK은 SDP body를 포함할 수 있음
        prack_body = base_params.get("prack_body", "")
        base_params["prack_body"] = prack_body
        base_params.setdefault("content_type", "application/sdp" if prack_body else "")
        base_params["content_length"] = len(prack_body.encode("utf-8"))
        template = PRACK_TEMPLATE

    elif msg_type == "UPDATE":
        # RFC 3311: 세션 파라미터 변경
        base_params.setdefault("session_expires", 1800)
        # to_tag: 다이얼로그 내 UPDATE
        to_tag = base_params.get("to_tag", "")
        base_params["to_tag"] = f";tag={to_tag}" if to_tag else ""
        origin_ip = base_params.get("pcscf_host", "0.0.0.0")
        sdp_body = base_params.get("sdp_body") or _default_sdp(base_params["from_user"], origin_ip)
        base_params["sdp_body"] = sdp_body
        base_params["content_length"] = len(sdp_body.encode("utf-8"))
        template = UPDATE_TEMPLATE

    elif msg_type == "ACK":
        # RFC 3261: 200 OK 확인, 세션 수립 확정
        # to_tag: 다이얼로그 내 ACK
        to_tag = base_params.get("to_tag", "")
        base_params["to_tag"] = f";tag={to_tag}" if to_tag else ""
        template = ACK_TEMPLATE

    elif msg_type == "CANCEL":
        # RFC 3261: 미연결 요청 취소
        # CANCEL은 To 태그 없음 (아직 다이얼로그 미성립)
        template = CANCEL_TEMPLATE

    elif msg_type == "BYE":
        # RFC 3261: 세션 종료
        # to_tag: 다이얼로그 내 BYE
        to_tag = base_params.get("to_tag", "")
        base_params["to_tag"] = f";tag={to_tag}" if to_tag else ""
        # Reason 헤더 선택 (Q.850;cause=16 등)
        reason_value = base_params.get("reason", "")
        if reason_value:
            base_params["reason"] = f"Reason: {reason_value}\r\n"
        else:
            base_params["reason"] = ""
        template = BYE_TEMPLATE

    elif msg_type == "REFER":
        # RFC 3515: 통화 전달 요청
        # Refer-To 필수
        base_params.setdefault("refer_to", base_params.get("msisdn", "1002"))
        # to_tag: 다이얼로그 내 REFER
        to_tag = base_params.get("to_tag", "")
        base_params["to_tag"] = f";tag={to_tag}" if to_tag else ""
        template = REFER_TEMPLATE

    elif msg_type == "INFO":
        # RFC 6086: 세션 중 제어 정보 (DTMF 등)
        # to_tag: 다이얼로그 내 INFO
        to_tag = base_params.get("to_tag", "")
        base_params["to_tag"] = f";tag={to_tag}" if to_tag else ""
        base_params.setdefault("info_content_type", "application/dtmf-relay")
        info_body = base_params.get("info_body", "Signal=5\r\nDuration=160")
        base_params["info_body"] = info_body
        base_params["content_length"] = len(info_body.encode("utf-8"))
        template = INFO_TEMPLATE

    # =========================================================================
    # UE → IMS 전용 메서드 (퍼저가 UE에게 직접 전송 불가)
    # =========================================================================
    elif msg_type == "PUBLISH":
        # RFC 3903: Presence 상태 게시
        # ⚠️ UE → IMS 전용: 퍼저가 UE에게 직접 전송 불가
        base_params.setdefault("event_type", "presence")
        base_params.setdefault("expires", 3600)
        base_params.setdefault("content_type", "application/pidf+xml")
        # SIP-If-Match: 기존 게시 업데이트 시 사용
        sip_if_match = base_params.get("sip_if_match", "")
        if sip_if_match:
            base_params["sip_if_match"] = f"SIP-If-Match: {sip_if_match}\r\n"
        else:
            base_params["sip_if_match"] = ""
        publish_body = base_params.get("publish_body", "")
        base_params["publish_body"] = publish_body
        base_params["content_length"] = len(publish_body.encode("utf-8"))
        template = PUBLISH_TEMPLATE

    elif msg_type in ("200_OK", "200OK", "200 OK"):
        # =================================================================
        # SIP 200 OK 응답 (INVITE에 대한 응답)
        # =================================================================
        # CVE-2025-20727 공격용: Authentication-Info 헤더 인젝션
        base_params.setdefault("contact_user", base_params.get("msisdn", "111111"))
        base_params.setdefault("to_tag", uuid.uuid4().hex[:8])

        # Via 헤더 - 원래 INVITE의 Via를 그대로 사용해야 함
        # JSON에서 via 또는 via_headers로 전달받거나 기본값 생성
        via_value = base_params.get("via", "")
        if not via_value:
            # 기본 Via 생성 (실제로는 INVITE에서 복사해야 함)
            via_value = (
                f"Via: SIP/2.0/{transport} {base_params['pcscf_host']}:{base_params['pcscf_port']};"
                f"branch={base_params.get('branch', 'z9hG4bK' + uuid.uuid4().hex[:16])}\r\n"
            )
        elif not via_value.startswith("Via:"):
            via_value = f"Via: {via_value}\r\n"
        if not via_value.endswith("\r\n"):
            via_value += "\r\n"
        base_params["via"] = via_value

        # extra_headers: 추가 헤더들 (Authentication-Info 등)
        extra_headers = base_params.get("extra_headers", "")
        base_params["extra_headers"] = extra_headers

        # SDP body 설정 (Content-Length: 0 이면 빈 body)
        if base_params.get("no_sdp", False):
            base_params["sdp_body"] = ""
            base_params["content_length"] = 0
        else:
            origin_ip = base_params.get("media_ip", base_params.get("contact_host", "172.22.0.16"))
            rtp_port = base_params.get("rtp_port", 49152)
            sdp_body = base_params.get("sdp_body") or _default_sdp(
                base_params.get("msisdn", "111111"), origin_ip, rtp_port
            )
            base_params["sdp_body"] = sdp_body
            base_params["content_length"] = len(sdp_body.encode("utf-8"))
        template = RESPONSE_200_OK_SIMPLE_TEMPLATE

    else:
        # REGISTER (기본값)
        # ⚠️ UE → IMS 전용: 퍼저가 UE에게 직접 전송 불가
        base_params.setdefault("expires", 3600)
        # Authorization: 첫 REGISTER는 빈 문자열, 401 응답 후 재인증 시 채움
        auth_value = base_params.get("authorization", "")
        if auth_value:
            base_params["authorization"] = f"Authorization: {auth_value}\r\n"
        else:
            base_params["authorization"] = ""
        template = REGISTER_TEMPLATE

    message = template.format(**base_params)
    # 템플릿이 이미 CRLF를 포함하므로 별도 변환 없이 그대로 사용한다.
    return message


def apply_header_overrides(msg: str, header_name: str, new_value: str, no_space: bool = False) -> str:
    """
    SIP 메시지에서 헤더를 교체하거나 새로 추가.

    Args:
        msg: SIP 메시지
        header_name: 헤더 이름 (콜론으로 끝나면 공백 없이 붙임)
        new_value: 헤더 값
        no_space: True면 콜론 뒤 공백 없이 붙임

    Returns:
        수정된 SIP 메시지.
    """
    headers, body = _split_message(msg)
    header_lines = headers.split("\r\n")

    # 헤더 이름이 콜론으로 끝나면 공백 없이 붙임
    if header_name.endswith(":"):
        actual_name = header_name[:-1]
        separator = ":"
    elif no_space:
        actual_name = header_name
        separator = ":"
    else:
        actual_name = header_name
        separator = ": "

    target = f"{actual_name}:"

    replaced = False
    for idx, line in enumerate(header_lines):
        if line.lower().startswith(target.lower()):
            header_lines[idx] = f"{actual_name}{separator}{new_value}"
            replaced = True
            break

    if not replaced:
        header_lines.append(f"{actual_name}{separator}{new_value}")

    rebuilt = "\r\n".join(header_lines) + "\r\n\r\n" + body
    return rebuilt


def generate_messages(cfg: Dict) -> list[str]:
    """
    퍼징 설정에 따라 SIP 메시지 목록 생성.

    Returns:
        SIP 메시지 문자열 리스트.
    """
    fuzz_fields = cfg.get("fuzz_fields", {}) or {}
    raw_header_fuzz: Dict[str, Iterable] = fuzz_fields.get("headers", {}) or {}
    # 헤더 퍼징 값이 문자열 하나로 들어온 경우에도 리스트로 정규화.
    header_fuzz: Dict[str, list] = {}
    for name, values in raw_header_fuzz.items():
        if isinstance(values, (list, tuple)):
            header_fuzz[name] = list(values)
        elif values is None:
            header_fuzz[name] = []
        else:
            header_fuzz[name] = [values]

    sdp_candidates: Iterable[str] = fuzz_fields.get("sdp", []) or []
    content_candidates: Iterable[str] = fuzz_fields.get("content", []) or []
    # content가 단일 문자열이면 리스트로 변환
    if isinstance(content_candidates, str):
        content_candidates = [content_candidates]
    iterations = int(cfg.get("iterations") or 1)

    # Ensure we produce enough variants to cover fuzz lists.
    max_len = iterations
    for values in header_fuzz.values():
        try:
            max_len = max(max_len, len(values))
        except TypeError:
            pass
    try:
        max_len = max(max_len, len(sdp_candidates))
    except TypeError:
        pass
    try:
        max_len = max(max_len, len(content_candidates))
    except TypeError:
        pass

    messages = []
    for idx in range(max_len):
        iter_cfg = copy.deepcopy(cfg)
        base_params = iter_cfg.setdefault("base_params", {})
        base_params["branch"] = f"z9hG4bK{uuid.uuid4().hex[:8]}"
        base_params["call_id"] = f"{uuid.uuid4().hex}@fuzzer"
        base_params["from_tag"] = uuid.uuid4().hex[:8]
        base_params["cseq"] = idx + 1

        # MESSAGE 타입일 때 content를 message_body로 설정
        if content_candidates:
            content_body = content_candidates[idx % len(content_candidates)]
            content_body = _fill_random_token(content_body)
            content_body = _fill_hex_token(content_body)
            base_params["message_body"] = content_body

        msg = build_base_message(iter_cfg)
        _, base_body = _split_message(msg)

        # Header overrides
        for header_name, values in header_fuzz.items():
            if not values:
                continue
            seq_value = values[idx % len(values)]
            rendered_value = _fill_random_token(seq_value)
            rendered_value = _fill_hex_token(rendered_value)  # raw byte 토큰 처리
            msg = apply_header_overrides(msg, header_name, rendered_value)

        # SDP overrides
        if sdp_candidates:
            sdp_body = sdp_candidates[idx % len(sdp_candidates)]
            sdp_body = _fill_random_token(sdp_body)
            sdp_body = _fill_hex_token(sdp_body)
            msg = _with_body(msg, sdp_body)
        else:
            msg = _with_body(msg, base_body)

        messages.append(msg)

    return messages
