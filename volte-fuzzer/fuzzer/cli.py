# -*- coding: utf-8 -*-
"""
VoLTE/IMS SIP Fuzzer CLI.

VoLTE 네트워크의 SIP 프로토콜 보안 테스트 도구.

실행 모드:
    - Dumpipe (기본): P-CSCF 우회하여 UE에 직접 전송
    - P-CSCF: P-CSCF 경유 정상 SIP 흐름
    - Stateful: 상태머신 기반 시나리오 실행
    - Sniffing: 네트워크 스니핑 기반 반응형 공격

사용 예:
    # 도움말
    python cli.py help

    # 기본 퍼징 (Dumpipe 모드)
    python cli.py fuzz --config scenario.json --msisdn 222222

    # IP 직접 지정
    python cli.py fuzz --config scenario.json --ue-ip 10.20.20.2

    # P-CSCF 경유 모드
    python cli.py fuzz --config scenario.json --pcscf

    # Stateful 시나리오 (mode: stateful인 JSON)
    python cli.py fuzz --config scenarios/stateful/stateful_basic_call.json

    # Sniffing 시나리오 (sniffer.enabled: true인 JSON)
    python cli.py fuzz --config scenarios/stateful/reactive_auth_downgrade.json

    # 여러 시나리오 순차 실행
    python cli.py fuzz --config a.json b.json c.json --msisdn 222222

    # 병렬 퍼징
    python cli.py fuzz --config scenario.json --msisdn 222222 --parallel --workers 5

    # 모니터링 옵션
    python cli.py fuzz --config scenario.json --msisdn 222222 \\
        --with-adb --with-crash-monitor --with-pcap

    # 미리보기 (전송 없이 메시지 확인)
    python cli.py preview --config scenario.json
    python cli.py preview --config scenario.json --hex

    # 유틸리티
    python cli.py ue-list          # 등록된 UE 목록
    python cli.py route-check      # 라우팅 상태 확인
    python cli.py log-filter --file logs/adb/fuzz.log --keyword SIP

문서:
    docs/USAGE.md        - 상세 사용 가이드
    docs/ARCHITECTURE.md - 기술 아키텍처 설명
"""

from __future__ import annotations

# 프로젝트 루트를 sys.path에 추가 (monitor 패키지 접근용)
import sys
from pathlib import Path
_project_root = Path(__file__).parent.resolve()
if str(_project_root) not in sys.path:
    sys.path.insert(0, str(_project_root))

import argparse

from cli.fuzz import run_fuzz_unified
from cli.preview import run_preview_unified
from cli.monitoring import setup_logging
from tools.log_filter import filter_log
from tools.ue_lookup import UELookup, check_ue_route


def run_log_filter(file_path: str, keyword: str) -> None:
    """로그 파일 키워드 필터링."""
    filter_log(file_path, keyword)


def show_registered_ues() -> None:
    """등록된 UE 목록 표시."""
    print("=== Registered UEs ===")
    lookup = UELookup()
    contacts = lookup.get_all_registered_ues()

    if not contacts:
        print("No registered UEs found.")
        print("Make sure:")
        print("  1. Docker containers are running")
        print("  2. UE is registered to IMS network")
        return

    print(f"Found {len(contacts)} registered UE(s):\n")
    for idx, contact in enumerate(contacts, start=1):
        print(f"  [{idx}] MSISDN: {contact.msisdn}")
        print(f"      IP: {contact.contact_ip}:{contact.contact_port}")
        print(f"      IMPU: {contact.impu}")
        if contact.user_agent:
            print(f"      UA: {contact.user_agent}")
        print()


def check_route_status() -> None:
    """라우팅 상태 확인."""
    print("=== Route Status ===")

    ue_subnet = "10.20.20.0/24"
    upf_gateway = "172.22.0.8"
    has_route = check_ue_route(ue_subnet)

    print(f"UE Subnet: {ue_subnet}")
    print(f"UPF Gateway: {upf_gateway}")
    print(f"Route exists: {'Yes' if has_route else 'No'}")

    if not has_route:
        print()
        print("To add route manually:")
        print(f"  macOS: sudo route -n add -net {ue_subnet} {upf_gateway}")
        print(f"  Linux: sudo ip route add {ue_subnet} via {upf_gateway}")
        print()
        print("Or use: python cli.py fuzz --config <config> --msisdn <msisdn> --setup-route")


def show_scenario_help() -> None:
    """시나리오 정의 가이드 출력."""
    help_text = """
================================================================================
                        시나리오 정의 가이드
================================================================================

시나리오는 JSON 파일로 정의됩니다. 3가지 타입이 있습니다:

  1. Basic     - 단순 SIP 메시지 전송 (단일/반복)
  2. Stateful  - 상태머신 기반 시나리오 (응답에 따른 동작)
  3. Sniffing  - 네트워크 스니핑 기반 반응형 공격

--------------------------------------------------------------------------------
[1] BASIC 시나리오 - 단순 전송
--------------------------------------------------------------------------------

{
  "type": "INVITE",              // SIP 메서드: INVITE, REGISTER, OPTIONS, BYE...
  "transport": "UDP",            // 전송 프로토콜
  "dst_ip": "172.22.0.21",       // 목적지 IP (P-CSCF 또는 UE)
  "dst_port": 5060,              // 목적지 포트
  "iterations": 10,              // 반복 횟수
  "delay_ms": 100,               // 메시지 간 딜레이 (ms)

  "base_params": {               // 기본 SIP 파라미터
    "domain": "ims.mnc001.mcc001.3gppnetwork.org",
    "msisdn": "222222",          // 수신자 번호
    "from_user": "111111"        // 발신자 번호
  },

  "fuzz_fields": {               // 퍼징/커스텀 필드
    "headers": {
      "X-Custom": "value",
      "P-Asserted-Identity": "sip:attacker@domain"
    }
  }
}

실행: python cli.py fuzz --config basic.json --msisdn 222222

--------------------------------------------------------------------------------
[2] STATEFUL 시나리오 - 상태머신 기반
--------------------------------------------------------------------------------

{
  "mode": "stateful",            // ★ 필수: stateful 모드 지정

  "metadata": {
    "name": "Call Flow Test",
    "description": "INVITE -> 180 -> 200 -> ACK -> BYE"
  },

  "context": {                   // 공유 변수
    "domain": "ims.mnc001.mcc001.3gppnetwork.org",
    "caller": "111111",
    "callee": "222222"
  },

  "handlers": {
    "packet": {                  // 패킷 전송 설정
      "dst_ip": "10.20.20.2",
      "dst_port": 5060,
      "transport": "UDP"
    },
    "adb": {                     // ADB 설정 (선택)
      "enabled": true
    }
  },

  "state_machine": {
    "initial": "IDLE",           // 시작 상태
    "transitions": [
      {
        "from": "IDLE",
        "to": "INVITE_SENT",
        "trigger": "send_invite",
        "action": { "type": "sip", "method": "INVITE" }
      },
      {
        "from": "INVITE_SENT",
        "to": "RINGING",
        "trigger": "recv_180",
        "condition": { "response_code": 180 }
      }
    ]
  },

  "event_bindings": {            // 응답→트리거 매핑
    "on_response": [
      { "code": 180, "trigger": "recv_180" },
      { "code": 200, "trigger": "recv_200" }
    ]
  },

  "execution": {
    "type": "sequence",          // 실행 타입: sequence, attack
    "steps": [
      { "trigger": "send_invite" },
      { "wait_for": "recv_180", "timeout": 10 },
      { "delay": 1000 },
      { "trigger": "send_bye" }
    ]
  }
}

실행: python cli.py fuzz --config stateful.json

--------------------------------------------------------------------------------
[3] SNIFFING 시나리오 - 네트워크 감지 반응
--------------------------------------------------------------------------------

{
  "mode": "stateful",            // ★ 여전히 stateful 모드

  "metadata": {
    "name": "INVITE Intercept",
    "description": "INVITE 감지 시 BYE로 호 종료"
  },

  "sniffer": {                   // ★ 스니퍼 활성화
    "enabled": true,
    "interface": "br-volte",     // Docker 브릿지 인터페이스
    "ports": [5060, 4060, 6060]  // 감시할 포트
  },

  "triggers": [                  // ★ 트리거 정의
    {
      "name": "invite_detected",
      "source": "sniff",         // 소스: sniff, response, state, timer
      "on": {
        "method": "INVITE"       // 감지할 메서드
      },
      "filter": {                // 선택적 필터
        "has_header": "Authorization",
        "no_header": "Proxy-Authorization"
      },
      "actions": [               // 실행할 액션들
        {
          "type": "log",
          "message": "INVITE detected!"
        },
        {
          "type": "respond",
          "response_code": 486,
          "reason": "Busy Here"
        }
      ]
    }
  ],

  "execution": {
    "type": "reactive",          // ★ reactive 타입
    "timeout": 120,              // 전체 타임아웃 (초)
    "max_triggers": 10           // 최대 트리거 횟수
  }
}

실행: python cli.py fuzz --config sniffing.json

--------------------------------------------------------------------------------
트리거 소스 타입 (source)
--------------------------------------------------------------------------------

  sniff     네트워크에서 패킷 감지 시 발동
  response  내가 보낸 요청의 응답 수신 시 발동
  state     특정 상태에 진입 시 발동
  timer     지정 시간 경과 후 발동

--------------------------------------------------------------------------------
액션 타입 (type)
--------------------------------------------------------------------------------

  respond   SIP 응답 전송
            { "type": "respond", "response_code": 200, "reason": "OK" }

  request   SIP 요청 전송
            { "type": "request", "method": "BYE" }

            # 스니핑한 패킷의 dialog 정보로 요청 생성
            { "type": "request", "method": "BYE", "use_event_dialog": true }

  log       로그 출력
            { "type": "log", "message": "Something happened" }

  bind      헤더 추출 (context에 저장)
            { "type": "bind", "extract": ["From", "To", "Call-ID"] }

  adb       ADB 명령 실행
            { "type": "adb", "command": "tap_answer" }

--------------------------------------------------------------------------------
실행 타입 (execution.type)
--------------------------------------------------------------------------------

  sequence  순차 실행 - steps 배열 순서대로 실행
  reactive  반응형 - 스니핑 대기 → 트리거 발동
  hybrid    혼합 - 스니핑 + 순차 동시 실행
  attack    공격 - race_condition, random_walk 등

"""
    print(help_text)


def _build_fuzz_parser(sub) -> None:
    """fuzz 서브커맨드 파서 구성."""
    p_fuzz = sub.add_parser("fuzz", help="Run fuzzing (default: dumpipe mode)")
    p_fuzz.add_argument(
        "--config",
        nargs="+",
        required=True,
        help="Config JSON file(s). Multiple files = sequential execution",
    )

    # 모드 선택
    mode_group = p_fuzz.add_argument_group("mode selection")
    mode_group.add_argument(
        "--pcscf",
        action="store_true",
        help="P-CSCF proxy mode (default: dumpipe/direct mode)",
    )
    mode_group.add_argument(
        "--parallel",
        action="store_true",
        help="Enable parallel fuzzing",
    )
    mode_group.add_argument(
        "--workers",
        type=int,
        default=5,
        help="Number of parallel workers (default: 5)",
    )
    mode_group.add_argument(
        "--parallel-mode",
        choices=["scenarios", "targets", "combined"],
        default="scenarios",
        help="Parallel strategy (default: scenarios)",
    )

    # 타겟 지정
    target_group = p_fuzz.add_argument_group("target specification")
    target_group.add_argument(
        "--msisdn",
        help="Target UE MSISDN (lookup IP from P-CSCF)",
    )
    target_group.add_argument(
        "--ue-ip",
        help="Target UE IP (direct, no lookup)",
    )
    target_group.add_argument(
        "--ue-port",
        type=int,
        default=5060,
        help="Target UE SIP port (default: 5060)",
    )

    # Dumpipe 옵션
    dumpipe_group = p_fuzz.add_argument_group("dumpipe options")
    dumpipe_group.add_argument(
        "--setup-route",
        action="store_true",
        default=True,
        help="Auto-setup UE subnet route (default: enabled)",
    )
    dumpipe_group.add_argument(
        "--no-setup-route",
        action="store_false",
        dest="setup_route",
        help="Disable auto-setup UE subnet route",
    )
    dumpipe_group.add_argument(
        "--show-packet",
        action="store_true",
        help="Show packet hex dump before sending",
    )
    dumpipe_group.add_argument(
        "--keep-probe-id",
        action="store_true",
        help="Keep X-Probe-Id header (default: strip)",
    )

    # P-CSCF 모드 옵션
    pcscf_group = p_fuzz.add_argument_group("pcscf options")
    pcscf_group.add_argument(
        "--with-response",
        action="store_true",
        help="Enable SIP response capture and parsing",
    )

    # 모니터링 옵션
    monitor_group = p_fuzz.add_argument_group("monitoring options")
    monitor_group.add_argument(
        "--with-adb",
        action="store_true",
        help="Enable ADB logcat recording",
    )
    monitor_group.add_argument(
        "--with-crash-monitor",
        action="store_true",
        help="Enable Docker crash monitoring",
    )
    monitor_group.add_argument(
        "--with-pcap",
        action="store_true",
        help="Enable pcap capture",
    )
    monitor_group.add_argument(
        "--pcap-interface",
        help="Network interface for pcap (default: auto)",
    )
    monitor_group.add_argument(
        "--pcap-docker",
        action="store_true",
        help="Run tcpdump inside Docker",
    )

    # 세션 옵션
    session_group = p_fuzz.add_argument_group("session options")
    session_group.add_argument(
        "--session-name",
        help="Custom session name (default: config filename)",
    )


def _build_preview_parser(sub) -> None:
    """preview 서브커맨드 파서 구성."""
    p_preview = sub.add_parser(
        "preview",
        help="Preview generated messages without sending",
    )
    p_preview.add_argument(
        "--config",
        nargs="+",
        required=True,
        help="Config JSON file(s)",
    )
    p_preview.add_argument(
        "--parallel",
        action="store_true",
        help="Show parallel execution plan",
    )
    p_preview.add_argument(
        "--ue-ip",
        help="Override dst_ip in config",
    )
    p_preview.add_argument(
        "--ue-port",
        type=int,
        help="Override dst_port in config",
    )
    p_preview.add_argument(
        "--hex",
        action="store_true",
        help="Show hex dump of messages",
    )
    p_preview.add_argument(
        "--hex-header",
        help="Show hex dump of specific header only",
    )


def _build_utility_parsers(sub) -> None:
    """유틸리티 서브커맨드 파서들 구성."""
    # help
    p_help = sub.add_parser("help", help="Show help message")
    p_help.add_argument(
        "--scenarios",
        action="store_true",
        help="Show detailed scenario definition guide",
    )

    # log-filter
    p_log = sub.add_parser("log-filter", help="Filter log files by keyword")
    p_log.add_argument("--file", required=True, help="Log file path")
    p_log.add_argument("--keyword", required=True, help="Keyword to filter")

    # ue-list
    sub.add_parser("ue-list", help="Show registered UEs from P-CSCF")

    # route-check
    sub.add_parser("route-check", help="Check UE subnet routing status")


def main() -> None:
    """CLI 메인 진입점."""
    parser = argparse.ArgumentParser(
        description="VoLTE/IMS SIP Fuzzer - Security Testing Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Modes:
  Dumpipe (default)  P-CSCF 우회, UE 직접 전송 (malformed 패킷 테스트)
  P-CSCF (--pcscf)   P-CSCF 경유 정상 SIP 흐름
  Stateful           mode: stateful인 JSON → 상태머신 기반 실행
  Sniffing           sniffer.enabled: true → 네트워크 감지 반응형 공격

Examples:
  # 기본 퍼징 (Dumpipe 모드)
  python cli.py fuzz --config scenario.json --msisdn 222222

  # IP 직접 지정
  python cli.py fuzz --config scenario.json --ue-ip 10.20.20.2

  # P-CSCF 경유 모드
  python cli.py fuzz --config scenario.json --pcscf

  # Stateful 시나리오
  python cli.py fuzz --config scenarios/stateful/stateful_basic_call.json

  # Sniffing 시나리오
  python cli.py fuzz --config scenarios/stateful/reactive_auth_downgrade.json

  # 순차 실행
  python cli.py fuzz --config a.json b.json c.json --msisdn 222222

  # 병렬 퍼징
  python cli.py fuzz --config scenario.json --msisdn 222222 --parallel --workers 5

  # 모니터링
  python cli.py fuzz --config scenario.json --msisdn 222222 --with-adb --with-pcap

  # 미리보기
  python cli.py preview --config scenario.json --hex

Documentation:
  docs/USAGE.md        - 상세 사용 가이드
  docs/ARCHITECTURE.md - 기술 아키텍처 설명
        """,
    )

    sub = parser.add_subparsers(dest="cmd")

    # 서브커맨드 파서 구성
    _build_fuzz_parser(sub)
    _build_preview_parser(sub)
    _build_utility_parsers(sub)

    args = parser.parse_args()

    # 명령 실행
    if args.cmd == "help":
        if getattr(args, "scenarios", False):
            show_scenario_help()
        else:
            parser.print_help()
    elif args.cmd is None:
        parser.print_help()
    elif args.cmd == "fuzz":
        setup_logging()
        run_fuzz_unified(args)
    elif args.cmd == "preview":
        run_preview_unified(args)
    elif args.cmd == "log-filter":
        run_log_filter(args.file, args.keyword)
    elif args.cmd == "ue-list":
        show_registered_ues()
    elif args.cmd == "route-check":
        check_route_status()
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
