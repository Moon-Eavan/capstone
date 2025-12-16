"""
SIP 메시지 기본 템플릿.

사용 예:
    from fuzzer.templates import INVITE_TEMPLATE
    msg = INVITE_TEMPLATE.format(**params)

공통 필드를 채울 수 있도록 플레이스홀더를 남겨 두었고,
제너레이터가 Call-ID/branch/tag 등을 채워 넣는다.
"""

# =============================================================================
# SIP 응답 템플릿 (Response)
# =============================================================================

# 200 OK 응답 템플릿 (INVITE에 대한 응답) - 실제 VoLTE 패킷 기반
# CVE-2025-20727 타겟팅: Authentication-Info 헤더 인젝션
# 참고: Via, Record-Route는 원래 INVITE에서 복사해야 함
RESPONSE_200_OK_TEMPLATE = (
    "SIP/2.0 200 OK\r\n"
    "From: <sip:{from_user}@{domain}>;tag={from_tag}\r\n"
    "To: <tel:{msisdn};phone-context={domain}>;tag={to_tag}\r\n"
    "P-Preferred-Identity: <sip:{msisdn}@{domain}>\r\n"
    "P-Access-Network-Info: 3GPP-E-UTRAN-FDD;utran-cell-id-3gpp={cell_id}\r\n"
    "Contact: <sip:{msisdn}@{contact_host}:{contact_port}>"
    ';+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel";audio;video\r\n'
    "Supported: 100rel,histinfo,join,norefersub,replaces,timer\r\n"
    "Allow: INVITE,ACK,OPTIONS,BYE,CANCEL,UPDATE,INFO,PRACK,NOTIFY,MESSAGE,REFER\r\n"
    "Session-Expires: {session_expires};refresher=uac\r\n"
    "Min-SE: {min_se}\r\n"
    "Require: timer\r\n"
    "Call-ID: {call_id}\r\n"
    "CSeq: {cseq} INVITE\r\n"
    "{record_route}"
    "{via}"
    "{extra_headers}"
    "User-Agent: IM-client/OMA1.0 HW-Rto/V1.0\r\n"
    "Content-Length: {content_length}\r\n"
    "\r\n"
    "{sdp_body}"
)

# 간단한 200 OK 응답 템플릿 (퍼징용 - 최소 헤더)
# Via는 반드시 원래 INVITE의 Via를 그대로 사용해야 함
RESPONSE_200_OK_SIMPLE_TEMPLATE = (
    "SIP/2.0 200 OK\r\n"
    "From: <sip:{from_user}@{domain}>;tag={from_tag}\r\n"
    "To: <tel:{msisdn};phone-context={domain}>;tag={to_tag}\r\n"
    "Call-ID: {call_id}\r\n"
    "CSeq: {cseq} INVITE\r\n"
    "Contact: <sip:{msisdn}@{contact_host}:{contact_port}>\r\n"
    "Supported: 100rel,timer\r\n"
    "Allow: INVITE,ACK,OPTIONS,BYE,CANCEL,UPDATE,INFO,PRACK,NOTIFY,MESSAGE,REFER\r\n"
    "{via}"
    "{extra_headers}"
    "User-Agent: IM-client/OMA1.0 HW-Rto/V1.0\r\n"
    "Content-Length: {content_length}\r\n"
    "\r\n"
    "{sdp_body}"
)

# =============================================================================
# IMS → UE 방향 메서드
# =============================================================================

# NOTIFY 템플릿 (RFC 3265/6665)
# 네트워크가 단말에게 구독 정보 변경을 알림.
# Event: reg, presence, message-summary 등
# Subscription-State: active, pending, terminated (reason 파라미터 포함)
NOTIFY_TEMPLATE = (
    "NOTIFY sip:{msisdn}@{domain} SIP/2.0\r\n"
    "Via: SIP/2.0/{transport} {pcscf_host}:{pcscf_port};branch={branch}\r\n"
    "Max-Forwards: 70\r\n"
    "P-Asserted-Identity: <sip:{from_user}@{domain}>\r\n"
    "From: <sip:{from_user}@{domain}>;tag={from_tag}\r\n"
    "To: <sip:{msisdn}@{domain}>{to_tag}\r\n"
    "Call-ID: {call_id}\r\n"
    "CSeq: {cseq} NOTIFY\r\n"
    "Contact: <sip:{from_user}@{contact_host}:{contact_port};transport={transport_lower}>\r\n"
    "Event: {event_type}\r\n"
    "Subscription-State: {subscription_state}\r\n"
    "User-Agent: simple-sip-fuzzer\r\n"
    "Content-Type: {content_type}\r\n"
    "Content-Length: {content_length}\r\n"
    "\r\n"
    "{notify_body}"
)

# P-CSCF를 경유해 UE IP로 바로 흘리는 OPTIONS 템플릿.
# X-Probe-Id 헤더가 있으면 P-CSCF mo.cfg에서 등록 체크를 우회해
# route(RELAY)로 투명 중계된다.
OPTIONS_TEMPLATE = (
    "OPTIONS sip:{ue_ip}:{ue_port} SIP/2.0\r\n"
    "Via: SIP/2.0/{transport} {pcscf_host}:{pcscf_port};branch={branch}\r\n"
    "Max-Forwards: 70\r\n"
    "From: <sip:{from_user}@pcscf>;tag={from_tag}\r\n"
    "To: <sip:{from_user}@{ue_ip}:{ue_port}>\r\n"
    "Call-ID: {call_id}\r\n"
    "CSeq: {cseq} OPTIONS\r\n"
    "Contact: <sip:{from_user}@pcscf>\r\n"
    "Allow: INVITE, ACK, CANCEL, BYE, REFER, NOTIFY, OPTIONS, INFO, PRACK, UPDATE, MESSAGE, SUBSCRIBE\r\n"
    "User-Agent: simple-sip-fuzzer\r\n"
    "X-Probe-Id: {probe_id}\r\n"
    "Accept: application/sdp\r\n"
    "Content-Length: 0\r\n"
    "\r\n"
)

# =============================================================================
# 양방향 메서드 (UE ↔ IMS ↔ UE)
# =============================================================================

# INVITE 템플릿 - VoLTE 세션(통화) 생성 요청
# IMS/VoLTE 필수 헤더들 포함: P-Access-Network-Info, P-Preferred-Service, Accept-Contact 등
INVITE_TEMPLATE = (
    "INVITE sip:{msisdn}@{domain} SIP/2.0\r\n"
    "Via: SIP/2.0/{transport} {ue_ip}:{ue_port};branch={branch};rport\r\n"
    "Max-Forwards: 70\r\n"
    "{route}"
    "From: <sip:{from_user}@{from_domain}>;tag={from_tag}\r\n"
    'To: "{msisdn}"<tel:{msisdn};phone-context={from_domain}>\r\n'
    "Call-ID: {call_id}\r\n"
    "CSeq: {cseq} INVITE\r\n"
    "Contact: <sip:{from_user}@{ue_ip}:{ue_port};alias={ue_ip}~{ue_alias_port}~1>"
    ';+sip.instance="<urn:gsma:imei:{imei}>"'
    ';+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel"'
    ";audio;video;+g.3gpp.mid-call;+g.3gpp.srvcc-alerting"
    ";+g.3gpp.ps2cs-srvcc-orig-pre-alerting\r\n"
    'Accept-Contact: *;+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel"\r\n'
    "P-Access-Network-Info: 3GPP-E-UTRAN-FDD;utran-cell-id-3gpp={cell_id}\r\n"
    "P-Preferred-Service: urn:urn-7:3gpp-service.ims.icsi.mmtel\r\n"
    "P-Early-Media: supported\r\n"
    "Supported: 100rel,histinfo,join,norefersub,precondition,replaces,timer,sec-agree\r\n"
    "Allow: INVITE,ACK,OPTIONS,BYE,CANCEL,UPDATE,INFO,PRACK,NOTIFY,MESSAGE,REFER\r\n"
    "Accept: application/sdp,application/3gpp-ims+xml\r\n"
    "Session-Expires: {session_expires}\r\n"
    "Min-SE: {min_se}\r\n"
    "User-Agent: IM-client/OMA1.0 HW-Rto/V1.0\r\n"
    "Content-Type: application/sdp\r\n"
    "Content-Length: {content_length}\r\n"
    "\r\n"
    "{sdp_body}"
)

# PRACK 템플릿 (RFC 3262)
# 1xx 임시 응답에 대한 확인. 100rel 지원 필요.
# RAck: {rseq} {cseq} {method} 형식 (예: 776656 1 INVITE)
PRACK_TEMPLATE = (
    "PRACK sip:{msisdn}@{domain} SIP/2.0\r\n"
    "Via: SIP/2.0/{transport} {pcscf_host}:{pcscf_port};branch={branch}\r\n"
    "Max-Forwards: 70\r\n"
    "From: <sip:{from_user}@{domain}>;tag={from_tag}\r\n"
    "To: <sip:{msisdn}@{domain}>{to_tag}\r\n"
    "Call-ID: {call_id}\r\n"
    "CSeq: {cseq} PRACK\r\n"
    "RAck: {rseq} {rack_cseq} {rack_method}\r\n"
    "User-Agent: simple-sip-fuzzer\r\n"
    "Content-Type: {content_type}\r\n"
    "Content-Length: {content_length}\r\n"
    "\r\n"
    "{prack_body}"
)

# UPDATE 템플릿 (RFC 3311)
# 세션 파라미터 변경 (Early Media, SDP 재협상).
# Contact 필수, SDP body 선택.
UPDATE_TEMPLATE = (
    "UPDATE sip:{msisdn}@{domain} SIP/2.0\r\n"
    "Via: SIP/2.0/{transport} {pcscf_host}:{pcscf_port};branch={branch}\r\n"
    "Max-Forwards: 70\r\n"
    "From: <sip:{from_user}@{domain}>;tag={from_tag}\r\n"
    "To: <sip:{msisdn}@{domain}>{to_tag}\r\n"
    "Call-ID: {call_id}\r\n"
    "CSeq: {cseq} UPDATE\r\n"
    "Contact: <sip:{from_user}@{contact_host}:{contact_port};transport={transport_lower}>\r\n"
    "Session-Expires: {session_expires};refresher=uac\r\n"
    "Supported: timer\r\n"
    "User-Agent: simple-sip-fuzzer\r\n"
    "Content-Type: application/sdp\r\n"
    "Content-Length: {content_length}\r\n"
    "\r\n"
    "{sdp_body}"
)

# ACK 템플릿 (RFC 3261)
# 200 OK 응답 확인, 세션 수립 확정.
# CSeq는 원본 INVITE와 동일해야 함.
ACK_TEMPLATE = (
    "ACK sip:{msisdn}@{domain} SIP/2.0\r\n"
    "Via: SIP/2.0/{transport} {pcscf_host}:{pcscf_port};branch={branch}\r\n"
    "Max-Forwards: 70\r\n"
    "From: <sip:{from_user}@{domain}>;tag={from_tag}\r\n"
    "To: <sip:{msisdn}@{domain}>{to_tag}\r\n"
    "Call-ID: {call_id}\r\n"
    "CSeq: {cseq} ACK\r\n"
    "User-Agent: simple-sip-fuzzer\r\n"
    "Content-Length: 0\r\n"
    "\r\n"
)

# CANCEL 템플릿 (RFC 3261)
# 미연결 요청(Ringing 상태) 취소.
# branch는 원본 INVITE와 동일해야 함 (RFC 3261).
CANCEL_TEMPLATE = (
    "CANCEL sip:{msisdn}@{domain} SIP/2.0\r\n"
    "Via: SIP/2.0/{transport} {pcscf_host}:{pcscf_port};branch={branch}\r\n"
    "Max-Forwards: 70\r\n"
    "From: <sip:{from_user}@{domain}>;tag={from_tag}\r\n"
    "To: <sip:{msisdn}@{domain}>\r\n"
    "Call-ID: {call_id}\r\n"
    "CSeq: {cseq} CANCEL\r\n"
    "User-Agent: simple-sip-fuzzer\r\n"
    "Content-Length: 0\r\n"
    "\r\n"
)

# BYE 템플릿 (RFC 3261)
# 이미 연결된 세션 종료.
# Reason 헤더 선택 (Q.850;cause=16 등).
BYE_TEMPLATE = (
    "BYE sip:{msisdn}@{domain} SIP/2.0\r\n"
    "Via: SIP/2.0/{transport} {pcscf_host}:{pcscf_port};branch={branch}\r\n"
    "Max-Forwards: 70\r\n"
    "From: <sip:{from_user}@{domain}>;tag={from_tag}\r\n"
    "To: <sip:{msisdn}@{domain}>{to_tag}\r\n"
    "Call-ID: {call_id}\r\n"
    "CSeq: {cseq} BYE\r\n"
    "{reason}"
    "User-Agent: simple-sip-fuzzer\r\n"
    "Content-Length: 0\r\n"
    "\r\n"
)

# REFER 템플릿 (RFC 3515, RFC 3892)
# 통화 전달(Call Transfer) 요청.
# Refer-To 필수 (정확히 1개), Referred-By 선택.
REFER_TEMPLATE = (
    "REFER sip:{msisdn}@{domain} SIP/2.0\r\n"
    "Via: SIP/2.0/{transport} {pcscf_host}:{pcscf_port};branch={branch}\r\n"
    "Max-Forwards: 70\r\n"
    "From: <sip:{from_user}@{domain}>;tag={from_tag}\r\n"
    "To: <sip:{msisdn}@{domain}>{to_tag}\r\n"
    "Call-ID: {call_id}\r\n"
    "CSeq: {cseq} REFER\r\n"
    "Contact: <sip:{from_user}@{contact_host}:{contact_port};transport={transport_lower}>\r\n"
    "Refer-To: <sip:{refer_to}@{domain}>\r\n"
    "Referred-By: <sip:{from_user}@{domain}>\r\n"
    "User-Agent: simple-sip-fuzzer\r\n"
    "Content-Length: 0\r\n"
    "\r\n"
)

# INFO 템플릿 (RFC 6086)
# 세션 중 제어 정보 전송 (DTMF 등).
# Content-Type: application/dtmf-relay
# Body 예시: Signal=5\r\nDuration=160
INFO_TEMPLATE = (
    "INFO sip:{msisdn}@{domain} SIP/2.0\r\n"
    "Via: SIP/2.0/{transport} {pcscf_host}:{pcscf_port};branch={branch}\r\n"
    "Max-Forwards: 70\r\n"
    "From: <sip:{from_user}@{domain}>;tag={from_tag}\r\n"
    "To: <sip:{msisdn}@{domain}>{to_tag}\r\n"
    "Call-ID: {call_id}\r\n"
    "CSeq: {cseq} INFO\r\n"
    "User-Agent: simple-sip-fuzzer\r\n"
    "Content-Type: {info_content_type}\r\n"
    "Content-Length: {content_length}\r\n"
    "\r\n"
    "{info_body}"
)

# MESSAGE 템플릿 (RFC 3428)
# SMS over IMS, 인스턴트 메시지.
# Content-Type: text/plain으로 간단한 텍스트 메시지 전송.
MESSAGE_TEMPLATE = (
    "MESSAGE sip:{msisdn}@{domain} SIP/2.0\r\n"
    "Via: SIP/2.0/{transport} {pcscf_host}:{pcscf_port};branch={branch}\r\n"
    "Max-Forwards: 70\r\n"
    "P-Preferred-Identity: <sip:{from_user}@{domain}>\r\n"
    "P-Asserted-Identity: <sip:{from_user}@{domain}>\r\n"
    "From: <sip:{from_user}@{domain}>;tag={from_tag}\r\n"
    "To: <sip:{msisdn}@{domain}>\r\n"
    "Call-ID: {call_id}\r\n"
    "CSeq: {cseq} MESSAGE\r\n"
    "Contact: <sip:{from_user}@{contact_host}:{contact_port};transport={transport_lower}>\r\n"
    "Allow: INVITE, ACK, CANCEL, BYE, REFER, NOTIFY, OPTIONS, INFO, PRACK, UPDATE, MESSAGE, SUBSCRIBE\r\n"
    "User-Agent: simple-sip-fuzzer\r\n"
    "Content-Type: text/plain\r\n"
    "Content-Length: {content_length}\r\n"
    "\r\n"
    "{message_body}"
)

# =============================================================================
# UE → IMS 전용 메서드 (단말이 네트워크에 보고/요청)
# ⚠️ 주의: 이 메서드들은 UE가 IMS에 보내는 것으로, 퍼저가 UE에게 전송할 수 없음
# =============================================================================

# REGISTER 템플릿 (RFC 3261)
# 단말이 현재 위치(IP)와 사용 가능 상태를 IMS(Registrar)에 등록.
# ⚠️ UE → IMS 전용: 퍼저가 UE에게 직접 전송 불가
REGISTER_TEMPLATE = (
    "REGISTER sip:{domain} SIP/2.0\r\n"
    "Via: SIP/2.0/{transport} {pcscf_host}:{pcscf_port};branch={branch}\r\n"
    "Max-Forwards: 70\r\n"
    "From: <sip:{user}@{domain}>;tag={from_tag}\r\n"
    "To: <sip:{user}@{domain}>\r\n"
    "Call-ID: {call_id}\r\n"
    "CSeq: {cseq} REGISTER\r\n"
    "Contact: <sip:{user}@{contact_host}:{contact_port};transport={transport_lower}>\r\n"
    "Expires: {expires}\r\n"
    "Supported: path, gruu\r\n"
    "{authorization}"
    "User-Agent: simple-sip-fuzzer\r\n"
    "Content-Length: 0\r\n"
    "\r\n"
)

# SUBSCRIBE 템플릿 (RFC 3265/6665)
# 단말이 서버에게 특정 이벤트의 상태 변화를 알려달라고 요청.
# ⚠️ UE → IMS 전용: 퍼저가 UE에게 직접 전송 불가
SUBSCRIBE_TEMPLATE = (
    "SUBSCRIBE sip:{msisdn}@{domain} SIP/2.0\r\n"
    "Via: SIP/2.0/{transport} {pcscf_host}:{pcscf_port};branch={branch}\r\n"
    "Max-Forwards: 70\r\n"
    "P-Asserted-Identity: <sip:{from_user}@{domain}>\r\n"
    "From: <sip:{from_user}@{domain}>;tag={from_tag}\r\n"
    "To: <sip:{msisdn}@{domain}>\r\n"
    "Call-ID: {call_id}\r\n"
    "CSeq: {cseq} SUBSCRIBE\r\n"
    "Contact: <sip:{from_user}@{contact_host}:{contact_port};transport={transport_lower}>\r\n"
    "Event: {event_type}\r\n"
    "Expires: {expires}\r\n"
    "Accept: {accept}\r\n"
    "User-Agent: simple-sip-fuzzer\r\n"
    "Content-Length: 0\r\n"
    "\r\n"
)

# PUBLISH 템플릿 (RFC 3903)
# 단말이 Presence 상태 정보를 서버에 게시.
# ⚠️ UE → IMS 전용: 퍼저가 UE에게 직접 전송 불가
PUBLISH_TEMPLATE = (
    "PUBLISH sip:{msisdn}@{domain} SIP/2.0\r\n"
    "Via: SIP/2.0/{transport} {pcscf_host}:{pcscf_port};branch={branch}\r\n"
    "Max-Forwards: 70\r\n"
    "P-Preferred-Identity: <sip:{from_user}@{domain}>\r\n"
    "From: <sip:{from_user}@{domain}>;tag={from_tag}\r\n"
    "To: <sip:{msisdn}@{domain}>\r\n"
    "Call-ID: {call_id}\r\n"
    "CSeq: {cseq} PUBLISH\r\n"
    "Contact: <sip:{from_user}@{contact_host}:{contact_port};transport={transport_lower}>\r\n"
    "Event: {event_type}\r\n"
    "Expires: {expires}\r\n"
    "{sip_if_match}"
    "User-Agent: simple-sip-fuzzer\r\n"
    "Content-Type: {content_type}\r\n"
    "Content-Length: {content_length}\r\n"
    "\r\n"
    "{publish_body}"
)
