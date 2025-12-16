"""
ScenarioRunner - JSON 기반 Stateful 시나리오 실행기.

JSON 스키마에서 정의된 상태 머신, 이벤트 바인딩, 실행 계획을 파싱하고
적절한 실행기(sequence, attack, exploration, reactive)로 라우팅합니다.

통합 모드 지원:
- sequence: 순차 실행 (기존)
- attack: 공격 시나리오 (기존)
- exploration: 탐색 (기존)
- reactive: 스니핑 기반 반응형 (신규)
- hybrid: 스니핑 + 순차 혼합 (신규)
"""

from __future__ import annotations

# =============================================================================
# 경로 설정 (가장 먼저 실행 - 다른 import보다 앞서야 함)
# =============================================================================
import sys
from pathlib import Path

# fuzzer/runner.py → fuzzer/ → project_root/
_runner_file = Path(__file__).resolve()
_fuzzer_dir = _runner_file.parent
_project_root = _fuzzer_dir.parent

# project_root를 sys.path 맨 앞에 추가 (monitor 패키지 접근용)
if str(_project_root) not in sys.path:
    sys.path.insert(0, str(_project_root))

# =============================================================================
# 표준 라이브러리 임포트
# =============================================================================
import logging
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

# =============================================================================
# 내부 패키지 임포트
# =============================================================================
from fuzzer.core.state_machine import SipStateMachine
from fuzzer.core.transitions import Transition, TransitionType, SipState
from fuzzer.core.session_context import SessionContext
from fuzzer.handlers.event_dispatcher import EventDispatcher
from fuzzer.handlers.packet_handler import PacketHandler
from fuzzer.handlers.adb_controller import AdbController
from fuzzer.dumpipe import DumpipeSender
from fuzzer.attacks.race_condition import RaceConditionAttack
from fuzzer.attacks.random_walk import RandomWalkExplorer

# =============================================================================
# 스니퍼 임포트 (선택적) - 상세 디버깅 포함
# =============================================================================
SNIFFER_AVAILABLE = False
SCAPY_AVAILABLE = False
SipSniffer = None
SipEvent = None
is_scapy_available = lambda: False
_sniffer_import_error = None

# Step 1: scapy 직접 테스트
try:
    from scapy.all import AsyncSniffer, UDP, IP
    SCAPY_AVAILABLE = True
except ImportError as e:
    _sniffer_import_error = f"scapy import failed: {e}"
except Exception as e:
    _sniffer_import_error = f"scapy unexpected error: {e}"

# Step 2: monitor.sip_sniffer import (scapy가 있을 때만)
if SCAPY_AVAILABLE:
    try:
        from monitor.sip_sniffer import SipSniffer, SipEvent, is_scapy_available
        SNIFFER_AVAILABLE = True
    except ImportError as e:
        _sniffer_import_error = f"monitor.sip_sniffer import failed: {e}, sys.path={sys.path[:3]}"
    except Exception as e:
        _sniffer_import_error = f"monitor.sip_sniffer unexpected error: {e}"

# 디버깅 정보 출력 (import 시점에)
if not SNIFFER_AVAILABLE and _sniffer_import_error:
    logging.debug(f"[runner.py] {_sniffer_import_error}")
    logging.debug(f"[runner.py] project_root={_project_root}, exists={_project_root.exists()}")
    logging.debug(f"[runner.py] monitor_dir={_project_root / 'monitor'}, exists={(_project_root / 'monitor').exists()}")


@dataclass
class ScenarioResult:
    """시나리오 실행 결과."""

    status: str  # "success", "failed", "timeout", "error"
    states_visited: list[str] = field(default_factory=list)
    transitions_triggered: int = 0
    errors: list[str] = field(default_factory=list)
    metrics: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "status": self.status,
            "states_visited": self.states_visited,
            "transitions_triggered": self.transitions_triggered,
            "errors": self.errors,
            "metrics": self.metrics,
        }


@dataclass
class TriggerRule:
    """통합 트리거 규칙."""

    name: str
    source: str  # "sniff", "response", "state", "timer"
    on: Dict[str, Any] = field(default_factory=dict)
    filter: Dict[str, Any] = field(default_factory=dict)
    transition: Optional[str] = None
    actions: List[Dict[str, Any]] = field(default_factory=list)
    delay_ms: int = 0
    enabled: bool = True


class ScenarioRunner:
    """JSON 시나리오 실행기.

    JSON 스키마를 파싱하여:
    - StateMachine 구성
    - EventDispatcher 바인딩
    - 실행 계획에 따른 실행

    Example:
        runner = ScenarioRunner(
            config=json.load(open("scenario.json")),
            msisdn="222222",
            with_adb=True,
        )
        result = runner.execute()
    """

    def __init__(
        self,
        config: dict,
        ue_ip: str | None = None,
        ue_port: int = 5060,
        msisdn: str | None = None,
        with_adb: bool = False,
        session: Any = None,
    ):
        self.config = config
        self.ue_ip = ue_ip
        self.ue_port = ue_port
        self.msisdn = msisdn
        self.with_adb = with_adb
        self.session = session

        # 컴포넌트 초기화
        self.state_machine: SipStateMachine | None = None
        self.context: SessionContext | None = None
        self.dispatcher: EventDispatcher | None = None
        self.packet_handler: PacketHandler | None = None
        self.adb_controller: AdbController | None = None

        # 스니퍼 관련 (통합 모드)
        self.sniffer: Any = None  # SipSniffer
        self.triggers: List[TriggerRule] = []
        self._trigger_count = 0
        self._trigger_event = threading.Event()
        self._last_sniffed_event: Any = None
        self._running = False

        self._setup()

    def _setup(self) -> None:
        """JSON config에서 컴포넌트 초기화."""
        # Context 설정
        ctx_config = self.config.get("context", {})
        self.context = SessionContext(
            domain=ctx_config.get("domain", "ims.mnc001.mcc001.3gppnetwork.org"),
            caller=ctx_config.get("caller", self.msisdn or "111111"),
            callee=ctx_config.get("callee", "222222"),
        )

        # State Machine 구성
        sm_config = self.config.get("state_machine", {})
        self._build_state_machine(sm_config)

        # Handlers 초기화
        handlers_config = self.config.get("handlers", {})
        self._setup_handlers(handlers_config)

        # Event Bindings 설정 (기존 호환)
        bindings_config = self.config.get("event_bindings", {})
        self._setup_event_bindings(bindings_config)

        # 스니퍼 설정 (통합 모드)
        # "sniffer" 또는 "handlers.sniffer" 둘 다 지원
        sniffer_config = self.config.get("sniffer") or handlers_config.get("sniffer", {})
        self._setup_sniffer(sniffer_config)

        # 통합 트리거 설정
        triggers_config = self.config.get("triggers", [])
        self._setup_triggers(triggers_config)

    def _build_state_machine(self, sm_config: dict) -> None:
        """JSON에서 StateMachine 구성."""
        if not sm_config:
            # 기본 상태 머신 생성
            self.state_machine = SipStateMachine()
            return

        initial_str = sm_config.get("initial", "IDLE")
        initial_state = self._str_to_sip_state(initial_str)
        transitions = sm_config.get("transitions", [])

        self.state_machine = SipStateMachine(initial_state=initial_state)

        for trans in transitions:
            from_str = trans.get("from")
            to_str = trans.get("to")
            trigger = trans.get("trigger")
            action = trans.get("action")
            condition = trans.get("condition")

            from_state = self._str_to_sip_state(from_str)
            to_state = self._str_to_sip_state(to_str)

            # Action 타입 결정
            action_type = TransitionType.SIP_SEND
            if action:
                if action.get("type") == "adb":
                    action_type = TransitionType.ADB_TAP
                elif action.get("type") == "wait":
                    action_type = TransitionType.WAIT_EVENT

            # Transition 객체 생성
            transition = Transition(
                name=trigger,
                from_state=from_state,
                to_state=to_state,
                transition_type=action_type,
                action=self._build_action(action) if action else None,
                condition=self._build_condition(condition) if condition else None,
            )
            self.state_machine.add_transition(transition)

    def _str_to_sip_state(self, state_str: str) -> SipState:
        """문자열을 SipState enum으로 변환."""
        try:
            return SipState[state_str.upper()]
        except KeyError:
            logging.warning("Unknown state '%s', defaulting to IDLE", state_str)
            return SipState.IDLE

    def _build_action(self, action_config: dict) -> Callable | None:
        """Action config에서 callable 생성."""
        action_type = action_config.get("type")

        if action_type == "sip":
            method = action_config.get("method", "INVITE")
            return lambda ctx: self._send_sip(method, ctx)
        elif action_type == "adb":
            command = action_config.get("command", "tap_answer")
            return lambda ctx: self._execute_adb(command, ctx)

        return None

    def _build_condition(self, condition_config: dict) -> Callable | None:
        """Condition config에서 callable 생성."""
        if "response_code" in condition_config:
            code = condition_config["response_code"]
            return lambda ctx: ctx.get("last_response_code") == code
        return None

    def _setup_handlers(self, handlers_config: dict) -> None:
        """핸들러 초기화."""
        # PacketHandler
        packet_config = handlers_config.get("packet", {})
        dst_ip = packet_config.get("dst_ip", self.ue_ip)
        dst_port = packet_config.get("dst_port", self.ue_port or 5060)
        transport = packet_config.get("transport", "UDP")

        # DumpipeSender 생성
        sender = DumpipeSender(auto_route=True)

        # MSISDN 기반 contact IP 조회 (기존 dumpipe 방식)
        if self.msisdn:
            contact = sender.resolve_msisdn(self.msisdn)
            if contact:
                dst_ip = contact.contact_ip
                dst_port = contact.contact_port
                logging.info("Resolved MSISDN %s -> %s:%d", self.msisdn, dst_ip, dst_port)
            else:
                logging.warning("MSISDN %s not found, using dst_ip from config", self.msisdn)

        # 라우팅 확인/설정
        if not sender.check_route():
            logging.warning("UE route not found. Attempting to set up...")
            if sender.setup_route():
                logging.info("Route setup successful")
            else:
                logging.warning("Route setup failed. Packets may not reach UE.")

        # Context에 remote 정보 설정
        if dst_ip:
            self.context.remote_ip = dst_ip
            self.context.remote_port = dst_port

        self.packet_handler = PacketHandler(
            sender=sender,
            default_transport=transport,
        )

        # ADB Controller
        if self.with_adb:
            self.adb_controller = AdbController()

        # Event Dispatcher
        self.dispatcher = EventDispatcher()

    def _setup_event_bindings(self, bindings_config: dict) -> None:
        """이벤트 바인딩 설정."""
        if not self.dispatcher:
            return

        # Response 바인딩
        response_bindings = bindings_config.get("on_response", [])
        for binding in response_bindings:
            code = binding.get("code")
            trigger = binding.get("trigger")
            if code and trigger:
                self.dispatcher.on_response(code, lambda t=trigger: self.state_machine.trigger(t))

        # Request 바인딩
        request_bindings = bindings_config.get("on_request", [])
        for binding in request_bindings:
            method = binding.get("method")
            trigger = binding.get("trigger")
            if method and trigger:
                if method == "INVITE":
                    # INVITE는 특별 처리: 자동으로 응답 생성 후 trigger
                    self.dispatcher.on_request(
                        method,
                        lambda event, ctx, t=trigger: self._handle_incoming_invite(event, ctx, t),
                    )
                else:
                    self.dispatcher.on_request(method, lambda t=trigger: self.state_machine.trigger(t))

    def _setup_sniffer(self, sniffer_config: dict) -> None:
        """스니퍼 설정 (통합 모드)."""
        if not sniffer_config.get("enabled", False):
            return

        if not SNIFFER_AVAILABLE or not is_scapy_available():
            # 상세 에러 정보 출력
            if not SCAPY_AVAILABLE:
                logging.warning("scapy not available (pip install scapy), sniffer disabled")
            elif not SNIFFER_AVAILABLE:
                logging.warning("monitor.sip_sniffer import failed, sniffer disabled")
            else:
                logging.warning("is_scapy_available() returned False, sniffer disabled")
            if _sniffer_import_error:
                logging.warning("Detail: %s", _sniffer_import_error)
            return

        interface = sniffer_config.get("interface", "br-volte")
        ports = set(sniffer_config.get("ports", [5060]))
        filter_src_ip = sniffer_config.get("filter_src_ip")
        filter_dst_ip = sniffer_config.get("filter_dst_ip")

        self.sniffer = SipSniffer(
            interface=interface,
            ports=ports,
            filter_src_ip=filter_src_ip,
            filter_dst_ip=filter_dst_ip,
        )
        logging.info("Sniffer configured: interface=%s, ports=%s", interface, ports)

    def _setup_triggers(self, triggers_config: list) -> None:
        """통합 트리거 설정."""
        for trigger_cfg in triggers_config:
            rule = TriggerRule(
                name=trigger_cfg.get("name", "unnamed"),
                source=trigger_cfg.get("source", "response"),
                on=trigger_cfg.get("on", {}),
                filter=trigger_cfg.get("filter", {}),
                transition=trigger_cfg.get("transition"),
                actions=trigger_cfg.get("actions", []),
                delay_ms=trigger_cfg.get("delay_ms", 0),
            )
            self.triggers.append(rule)

            # 소스별 핸들러 등록
            if rule.source == "sniff" and self.sniffer:
                self._register_sniff_trigger(rule)
            elif rule.source == "response":
                self._register_response_trigger(rule)

            logging.info("✅ Registered trigger: %s (source=%s, on=%s)", rule.name, rule.source, rule.on)

    def _register_sniff_trigger(self, rule: TriggerRule) -> None:
        """스니핑 트리거 등록."""
        method = rule.on.get("method")
        response_code = rule.on.get("code")

        def handler(event: SipEvent) -> None:
            if not rule.enabled:
                return

            # 필터 확인
            if not self._check_trigger_filter(rule, event):
                return

            # 트리거 실행
            self._execute_trigger(rule, event)

        if method:
            self.sniffer.add_method_handler(method.upper(), handler)
            logging.info("📌 Added sniffer method handler: %s (trigger: %s)", method.upper(), rule.name)
        if response_code:
            self.sniffer.add_response_handler(response_code, handler)
            logging.info("📌 Added sniffer response handler: %d (trigger: %s)", response_code, rule.name)

    def _register_response_trigger(self, rule: TriggerRule) -> None:
        """응답 트리거 등록 (기존 event_bindings 대체)."""
        code = rule.on.get("code")
        if code and self.dispatcher:
            def handler():
                self._execute_trigger(rule, None)
            self.dispatcher.on_response(code, handler)

    def _check_trigger_filter(self, rule: TriggerRule, event: Any) -> bool:
        """트리거 필터 조건 확인."""
        if not event or not rule.filter:
            return True

        # IP 필터
        src_ip = rule.filter.get("src_ip")
        if src_ip and event.source_addr:
            if event.source_addr[0] != src_ip:
                return False

        dst_ip = rule.filter.get("dst_ip")
        if dst_ip and hasattr(event, 'dest_addr') and event.dest_addr:
            if event.dest_addr[0] != dst_ip:
                return False

        # 헤더 필터
        has_header = rule.filter.get("has_header")
        if has_header and has_header not in event.headers:
            return False

        no_header = rule.filter.get("no_header")
        if no_header and no_header in event.headers:
            return False

        return True

    def _execute_trigger(self, rule: TriggerRule, event: Any) -> None:
        """트리거 실행."""
        self._trigger_count += 1
        self._last_sniffed_event = event

        event_desc = "unknown"
        if event:
            if hasattr(event, 'method') and event.method:
                event_desc = event.method
            elif hasattr(event, 'response_code') and event.response_code:
                event_desc = str(event.response_code)

        logging.info("🎯 Trigger [%s] fired: %s", rule.name, event_desc)

        # 지연 적용
        if rule.delay_ms > 0:
            time.sleep(rule.delay_ms / 1000.0)

        # 액션 실행
        for action in rule.actions:
            self._execute_action(action, event)

        # 상태 전이
        if rule.transition and self.state_machine:
            try:
                self.state_machine.trigger(rule.transition)
                logging.info("🔄 State transition: %s", rule.transition)
            except Exception as e:
                logging.warning("State transition %s failed: %s", rule.transition, e)

        # 이벤트 시그널
        self._trigger_event.set()

    def _execute_action(self, action: dict, event: Any) -> None:
        """액션 실행."""
        action_type = action.get("type", "log")
        delay_ms = action.get("delay_ms", 0)

        if delay_ms > 0:
            time.sleep(delay_ms / 1000.0)

        if action_type == "respond":
            self._action_respond(action, event)
        elif action_type == "request":
            self._action_request(action, event)
        elif action_type == "bind":
            self._action_bind(action, event)
        elif action_type == "adb":
            self._action_adb(action)
        elif action_type == "log":
            message = action.get("message", "Trigger activated")
            logging.info("[LOG] %s", message)
        else:
            logging.warning("Unknown action type: %s", action_type)

    def _action_respond(self, action: dict, event: Any) -> None:
        """응답 액션."""
        if not event or not hasattr(event, 'source_addr'):
            logging.warning("Cannot respond: no source event")
            return

        response_code = action.get("response_code", 200)
        reason = action.get("reason", self._get_default_reason(response_code))
        extra_headers = action.get("headers", {})

        # 템플릿 변수 치환
        if self.context:
            for key, value in extra_headers.items():
                if isinstance(value, str) and "{context." in value:
                    extra_headers[key] = value.replace(
                        "{context.domain}", self.context.domain or ""
                    )

        # 응답 메시지 생성
        response = self._build_sip_response(event, response_code, reason, extra_headers)

        # 타겟 결정: 액션에서 지정 > Via에서 추출 > 이벤트 소스
        target_ip = action.get("target_ip")
        target_port = action.get("target_port")
        use_via = action.get("use_via", False)  # Via 헤더에서 UE 주소 추출

        logging.info("🔍 use_via=%s, target_ip=%s, target_port=%s", use_via, target_ip, target_port)

        if not target_ip:
            if use_via and event.headers:
                # Via 헤더에서 원래 UE 주소 추출 (마지막 Via = 원래 발신자)
                via_header = event.headers.get("Via", "")
                logging.info("🔍 Via header: %s", via_header[:150] if via_header else "EMPTY")
                ue_addr = self._extract_ue_from_via(via_header)
                logging.info("🔍 Extracted ue_addr: %s", ue_addr)
                if ue_addr:
                    target_ip, target_port = ue_addr
                    logging.info("📍 Extracted UE from Via: %s:%d", target_ip, target_port)

            if not target_ip:
                # 기본: 이벤트 소스로 응답
                target_ip, target_port = event.source_addr
                logging.info("📍 Fallback to event source: %s:%d", target_ip, target_port)

        target_port = target_port or 5060
        logging.info("📍 Final target: %s:%d", target_ip, target_port)

        sender = DumpipeSender(auto_route=False)
        result = sender.send_direct(
            ue_ip=target_ip,
            ue_port=target_port,
            message=response,
            wait_response=False,
        )

        if result.success:
            logging.info("📤 Sent %d %s to %s:%d", response_code, reason, target_ip, target_port)
            logging.info("📝 Response packet:\n%s", response)
        else:
            logging.error("Failed to send response: %s", result.error)

    def _extract_ue_from_via(self, via_header: str) -> Optional[tuple]:
        """Via 헤더에서 원래 UE 주소 추출.

        Via 헤더는 역순으로 쌓이므로, 마지막(또는 received/rport가 있는) Via가 UE.
        예: Via: SIP/2.0/UDP 10.20.20.4:6100;received=10.20.20.4;rport=6101
        """
        import re

        # 여러 Via가 있을 수 있음 (쉼표 또는 별도 헤더로)
        # received와 rport가 있는 Via 찾기 (실제 UE 주소)
        received_match = re.search(r'received=([0-9.]+)', via_header)
        rport_match = re.search(r'rport=(\d+)', via_header)

        if received_match:
            ip = received_match.group(1)
            port = int(rport_match.group(1)) if rport_match else 5060
            return (ip, port)

        # received가 없으면 Via의 host:port 추출
        via_match = re.search(r'SIP/2\.0/(?:UDP|TCP)\s+([0-9.]+):(\d+)', via_header)
        if via_match:
            return (via_match.group(1), int(via_match.group(2)))

        return None

    def _action_request(self, action: dict, event: Any) -> None:
        """요청 액션.

        use_event_dialog=true 시 스니핑한 이벤트의 dialog 정보로 요청 생성.
        """
        method = action.get("method", "OPTIONS")
        target_ip = action.get("target_ip")
        target_port = action.get("target_port", 5060)
        use_event_dialog = action.get("use_event_dialog", False)

        # 타겟이 없으면 이벤트 소스 사용
        if not target_ip and event and hasattr(event, 'source_addr'):
            target_ip, target_port = event.source_addr

        if not target_ip:
            logging.warning("Cannot send request: no target")
            return

        # 이벤트 dialog 기반 요청 생성
        if use_event_dialog and event and hasattr(event, 'headers'):
            message = self._build_sip_request_from_event(event, method, action)
            if message:
                sender = DumpipeSender(auto_route=False)
                result = sender.send_direct(
                    ue_ip=target_ip,
                    ue_port=target_port,
                    message=message,
                    wait_response=False,
                )
                if result.success:
                    logging.info("📤 Sent %s (dialog-based) to %s:%d", method, target_ip, target_port)
            return

        # 기존 방식: 새 메시지 생성
        from fuzzer.generator import generate_messages
        cfg = action.get("config", {})
        cfg["type"] = method
        cfg["dst_ip"] = target_ip
        cfg["dst_port"] = target_port

        messages = generate_messages(cfg)
        if messages:
            sender = DumpipeSender(auto_route=False)
            result = sender.send_direct(
                ue_ip=target_ip,
                ue_port=target_port,
                message=messages[0],
                wait_response=False,
            )
            if result.success:
                logging.info("📤 Sent %s to %s:%d", method, target_ip, target_port)

    def _build_sip_request_from_event(
        self,
        event: Any,
        method: str,
        action: dict,
    ) -> Optional[str]:
        """스니핑한 이벤트 기반 SIP 요청 생성.

        INVITE를 스니핑한 후 BYE/CANCEL 등을 보낼 때 사용.
        """
        headers = event.headers

        # Request-URI 결정
        request_uri = action.get("request_uri")
        if not request_uri:
            # To 헤더에서 추출
            to_header = headers.get("To", "")
            if "<" in to_header and ">" in to_header:
                request_uri = to_header.split("<")[1].split(">")[0]
            else:
                request_uri = to_header.split(";")[0] if ";" in to_header else to_header

        if not request_uri:
            logging.warning("Cannot determine Request-URI")
            return None

        lines = [f"{method} {request_uri} SIP/2.0"]

        # 필수 헤더 복사 (Via, From, To, Call-ID)
        for hdr in ["Via", "From", "To", "Call-ID"]:
            if hdr in headers:
                lines.append(f"{hdr}: {headers[hdr]}")

        # CSeq - 새 번호로 생성
        original_cseq = headers.get("CSeq", "1 INVITE")
        cseq_num = int(original_cseq.split()[0]) + 1
        lines.append(f"CSeq: {cseq_num} {method}")

        # Max-Forwards
        lines.append("Max-Forwards: 70")

        # Contact (옵션)
        if "Contact" in headers:
            lines.append(f"Contact: {headers['Contact']}")

        # 추가 헤더
        extra_headers = action.get("headers", {})
        for key, value in extra_headers.items():
            lines.append(f"{key}: {value}")

        lines.append("Content-Length: 0")
        lines.append("")
        lines.append("")

        return "\r\n".join(lines)

    def _action_bind(self, action: dict, event: Any) -> None:
        """바인딩 액션 (헤더 추출)."""
        if not event or not self.context:
            return

        extract = action.get("extract", [])
        for header in extract:
            if header in event.headers:
                value = event.headers[header]
                setattr(self.context, header.lower().replace("-", "_"), value)
                logging.debug("Bound %s = %s", header, value[:50] if len(value) > 50 else value)

    def _action_adb(self, action: dict) -> None:
        """ADB 액션."""
        command = action.get("command", "")
        if self.adb_controller:
            self._execute_adb(command, {})

    def _build_sip_response(
        self,
        event: Any,
        code: int,
        reason: str,
        extra_headers: dict,
    ) -> str:
        """SIP 응답 메시지 빌드."""
        lines = [f"SIP/2.0 {code} {reason}"]

        # 필수 헤더 복사
        for hdr in ["Via", "From", "To", "Call-ID", "CSeq"]:
            if hdr in event.headers:
                lines.append(f"{hdr}: {event.headers[hdr]}")

        # 추가 헤더
        for key, value in extra_headers.items():
            lines.append(f"{key}: {value}")

        lines.append("Content-Length: 0")
        lines.append("")
        lines.append("")

        return "\r\n".join(lines)

    def _get_default_reason(self, code: int) -> str:
        """기본 응답 사유."""
        reasons = {
            100: "Trying", 180: "Ringing", 200: "OK",
            400: "Bad Request", 401: "Unauthorized", 403: "Forbidden",
            404: "Not Found", 407: "Proxy Authentication Required",
            408: "Request Timeout", 480: "Temporarily Unavailable",
            486: "Busy Here", 487: "Request Terminated",
            488: "Not Acceptable Here", 500: "Server Internal Error",
            503: "Service Unavailable",
        }
        return reasons.get(code, "Unknown")

    def _send_sip(self, method: str, ctx: dict, wait_response: bool = True) -> tuple[bool, int | None]:
        """SIP 메시지 전송 및 응답 수신.

        Returns:
            (success, response_code): 전송 성공 여부와 응답 코드 (없으면 None)
        """
        if not self.packet_handler:
            logging.warning("PacketHandler not initialized")
            return False, None

        method_map = {
            "INVITE": self.packet_handler.send_invite,
            "ACK": self.packet_handler.send_ack,
            "BYE": self.packet_handler.send_bye,
            "CANCEL": self.packet_handler.send_cancel,
            "OPTIONS": self.packet_handler.send_options,
            "REGISTER": self.packet_handler.send_register,
        }

        sender = method_map.get(method.upper())
        if not sender:
            logging.warning("Unknown SIP method: %s", method)
            return False, None

        # 응답 대기하여 전송
        result = sender(self.context, wait_response=wait_response)

        # result가 bool인 경우 (기존 호환)
        if isinstance(result, bool):
            return result, None

        # result가 DumpipeResult인 경우
        if hasattr(result, 'response') and result.response:
            response_code = result.response.code
            logging.info("📥 Received response: %d %s", response_code, result.response.reason)
            return result.success, response_code

        return result.success if hasattr(result, 'success') else bool(result), None

    def _execute_adb(self, command: str, ctx: dict) -> bool:
        """ADB 명령 실행."""
        if not self.adb_controller:
            logging.warning("AdbController not initialized")
            return False

        command_map = {
            "tap_answer": self.adb_controller.tap_answer_button,
            "tap_reject": self.adb_controller.tap_reject_button,
            "tap_end": self.adb_controller.tap_end_button,
        }

        executor = command_map.get(command)
        if executor:
            return executor()

        logging.warning("Unknown ADB command: %s", command)
        return False

    def execute(self) -> dict:
        """시나리오 실행."""
        execution = self.config.get("execution", {})
        exec_type = execution.get("type", "sequence")

        logging.info("Executing scenario: type=%s", exec_type)

        if exec_type == "sequence":
            result = self._execute_sequence(execution)
        elif exec_type == "attack":
            result = self._execute_attack(execution)
        elif exec_type == "exploration":
            result = self._execute_exploration(execution)
        elif exec_type == "reactive":
            result = self._execute_reactive(execution)
        elif exec_type == "hybrid":
            result = self._execute_hybrid(execution)
        else:
            logging.error("Unknown execution type: %s", exec_type)
            result = ScenarioResult(status="error", errors=[f"Unknown type: {exec_type}"])

        return result.to_dict()

    def _execute_sequence(self, execution: dict) -> ScenarioResult:
        """순차 실행."""
        steps = execution.get("steps", [])
        result = ScenarioResult(status="success")

        # 응답 코드 → 트리거 매핑 생성
        response_triggers = {}
        bindings = self.config.get("event_bindings", {}).get("on_response", [])
        for binding in bindings:
            code = binding.get("code")
            trigger = binding.get("trigger")
            if code and trigger:
                response_triggers[code] = trigger

        last_response_code = None

        for step in steps:
            trigger = step.get("trigger")
            wait_for = step.get("wait_for")
            timeout = step.get("timeout", 5)
            delay = step.get("delay")

            # 딜레이 처리
            if delay:
                import time
                logging.info("⏳ Delay: %dms", delay)
                time.sleep(delay / 1000.0)
                continue

            if trigger:
                logging.info("🎯 Triggering: %s", trigger)
                try:
                    # 상태 전이 실행
                    transition = self.state_machine.get_transition(trigger)
                    if transition and transition.action:
                        # SIP 전송 액션인 경우
                        action_config = self._get_action_config(trigger)
                        if action_config and action_config.get("type") == "sip":
                            method = action_config.get("method", "INVITE")
                            success, response_code = self._send_sip(method, {}, wait_response=True)

                            if response_code:
                                last_response_code = response_code
                                logging.info("📨 Response %d received", response_code)

                                # 응답에 해당하는 트리거 자동 실행
                                if response_code in response_triggers:
                                    resp_trigger = response_triggers[response_code]
                                    logging.info("🔄 Auto-triggering: %s (from response %d)", resp_trigger, response_code)
                                    try:
                                        self.state_machine.trigger(resp_trigger)
                                        result.transitions_triggered += 1
                                        result.states_visited.append(self.state_machine.current_state.name)
                                    except Exception as e:
                                        logging.warning("Auto-trigger %s failed: %s", resp_trigger, e)
                        else:
                            # 일반 액션 (ADB 등)
                            transition.action(self.context)

                    self.state_machine.trigger(trigger)
                    result.transitions_triggered += 1
                    result.states_visited.append(self.state_machine.current_state.name)

                except Exception as e:
                    result.errors.append(f"Trigger {trigger} failed: {e}")
                    logging.error("Trigger %s failed: %s", trigger, e)
                    result.status = "failed"
                    break

            if wait_for:
                logging.info("⏳ Waiting for: %s (timeout=%ds)", wait_for, timeout)
                # wait_for는 이미 응답 수신 시 자동 처리됨
                # 추가 대기가 필요하면 여기서 처리
                pass

        return result

    def _get_action_config(self, trigger_name: str) -> dict | None:
        """트리거에 해당하는 액션 설정 가져오기."""
        transitions = self.config.get("state_machine", {}).get("transitions", [])
        for trans in transitions:
            if trans.get("trigger") == trigger_name:
                return trans.get("action")
        return None

    def _execute_attack(self, execution: dict) -> ScenarioResult:
        """공격 시나리오 실행."""
        attack_type = execution.get("attack_type", "race_condition")
        config = execution.get("config", {})

        result = ScenarioResult(status="success")

        if attack_type == "race_condition":
            attacker = RaceConditionAttack(
                state_machine=self.state_machine,
                packet_handler=self.packet_handler,
                context=self.context,
            )

            concurrent = config.get("concurrent_count", 5)
            target = config.get("target_trigger", "send_invite")

            attack_result = attacker.execute(
                target_trigger=target,
                concurrent_count=concurrent,
            )

            result.metrics = attack_result
            result.transitions_triggered = concurrent
        else:
            result.errors.append(f"Unknown attack type: {attack_type}")
            result.status = "error"

        return result

    def _execute_exploration(self, execution: dict) -> ScenarioResult:
        """탐색 시나리오 실행."""
        config = execution.get("config", {})
        strategy = config.get("strategy", "random_walk")

        result = ScenarioResult(status="success")

        if strategy == "random_walk":
            explorer = RandomWalkExplorer(
                state_machine=self.state_machine,
                packet_handler=self.packet_handler,
                context=self.context,
            )

            max_steps = config.get("max_steps", 100)
            seed = config.get("seed")

            explore_result = explorer.explore(
                max_steps=max_steps,
                seed=seed,
            )

            result.states_visited = explore_result.get("states_visited", [])
            result.transitions_triggered = explore_result.get("transitions", 0)
            result.metrics = explore_result
        else:
            result.errors.append(f"Unknown exploration strategy: {strategy}")
            result.status = "error"

        return result

    def _execute_reactive(self, execution: dict) -> ScenarioResult:
        """반응형 (이벤트 기반 또는 스니핑 기반) 실행."""
        result = ScenarioResult(status="success")

        # Sniffer 기반 반응형 모드 (우선순위 1: 네트워크 스니핑)
        # SIP 라우팅이 예측 불가능하고 동적 포트를 사용하므로 스니퍼가 더 신뢰할 수 있음
        if self.sniffer:
            logging.info("🎯 Using Sniffer-based reactive mode (network sniffing for all ports)")
            return self._execute_reactive_sniffer(execution)

        # EventDispatcher 기반 반응형 모드 (우선순위 2: 이벤트 디스패처)
        if self.dispatcher and not self.dispatcher.is_running():
            logging.info("🎧 Starting EventDispatcher on port %d (reactive mode)", self.dispatcher.bind_port)
            self.dispatcher.start(self.context)
            return self._execute_reactive_dispatcher(execution)

        # 둘 다 없으면 오류
        result.status = "error"
        result.errors.append("Neither Sniffer nor EventDispatcher configured. Set sniffer.enabled=true or event.enabled=true in handlers")
        return result

    def _execute_reactive_sniffer(self, execution: dict) -> ScenarioResult:
        """Sniffer 기반 반응형 모드 실행 (네트워크 스니핑)."""
        result = ScenarioResult(status="success")

        timeout = execution.get("timeout", 60)
        max_triggers = execution.get("max_triggers", 10)
        stop_on_first = execution.get("stop_on_first", False)
        stop_on_state = execution.get("stop_on_state")

        # 스니퍼 시작
        if not self.sniffer.start():
            result.status = "error"
            result.errors.append("Failed to start sniffer")
            return result

        self._running = True
        logging.info("⏳ Waiting for incoming SIP requests (timeout=%ds, max_triggers=%d)", timeout, max_triggers)

        try:
            trigger_count = 0
            start_time = time.time()

            while trigger_count < max_triggers:
                # 타임아웃 체크
                elapsed = time.time() - start_time
                if elapsed >= timeout:
                    logging.info("⏱️  Timeout reached (%.1fs)", timeout)
                    result.status = "timeout"
                    break

                # 트리거 대기
                remaining = timeout - elapsed
                self._trigger_event.clear()
                triggered = self._trigger_event.wait(timeout=min(remaining, 5.0))

                if triggered:
                    trigger_count += 1
                    result.transitions_triggered = trigger_count
                    logging.info("✅ Trigger %d/%d processed", trigger_count, max_triggers)

                    # 상태 기록
                    if self.state_machine:
                        result.states_visited.append(self.state_machine.current_state.name)

                    # 종료 조건 확인
                    if stop_on_first:
                        logging.info("stop_on_first enabled, stopping")
                        break

                    if stop_on_state and self.state_machine:
                        current = self.state_machine.current_state.name
                        if current.upper() == stop_on_state.upper():
                            logging.info("Reached target state: %s", stop_on_state)
                            break

        except KeyboardInterrupt:
            logging.info("Interrupted by user")
            result.status = "interrupted"
        finally:
            self._running = False
            sniffer_stats = self.sniffer.stop()

            # 통계 저장
            result.metrics = {
                "triggers_detected": self._trigger_count,
                "sniffer_packets_total": sniffer_stats.packets_total if sniffer_stats else 0,
                "sniffer_packets_sip": sniffer_stats.packets_sip if sniffer_stats else 0,
            }

            logging.info(
                "📊 Sniffer stopped. Stats: %s",
                result.metrics
            )

        return result

    def _handle_incoming_invite(self, event: "SipEvent", ctx: SessionContext, trigger: str) -> None:
        """
        Handle incoming INVITE request in reactive mode.

        Automatically sends 200 OK response with malicious Authentication-Info header.

        Args:
            event: SipEvent from EventDispatcher
            ctx: SessionContext
            trigger: State machine trigger to activate after response
        """
        try:
            logging.info(f"📨 Received INVITE from {event.source_addr}")

            # Update context with received INVITE data
            if hasattr(event, "call_id") and event.call_id:
                ctx.call_id = event.call_id
            if hasattr(event, "cseq") and event.cseq:
                ctx.cseq = event.cseq
            if hasattr(event, "from_tag") and event.from_tag:
                ctx.from_tag = event.from_tag

            # Send 200 OK response with malicious Authentication-Info
            if self.packet_handler:
                success = self.packet_handler.send_response_200ok_with_authinfo(event)
                if success:
                    logging.info("✅ Malicious 200 OK with Authentication-Info injection sent")
                    # Auto-trigger response_sent after successful send
                    self.state_machine.trigger("response_sent")
                else:
                    logging.warning("⚠️  Failed to send 200 OK response")
            else:
                logging.error("❌ PacketHandler not available")

            # Trigger state machine transition for recv_invite
            if trigger:
                self.state_machine.trigger(trigger)
                logging.info(f"🔄 Triggered state machine: {trigger}")

        except Exception as e:
            logging.error(f"❌ Error handling incoming INVITE: {e}", exc_info=True)

    def _execute_reactive_dispatcher(self, execution: dict) -> ScenarioResult:
        """EventDispatcher 기반 반응형 실행 (INVITE 수신 → 응답)."""
        result = ScenarioResult(status="success")

        timeout = execution.get("timeout", 60)
        max_triggers = execution.get("max_triggers", 1)

        self._running = True
        logging.info("⏳ Waiting for incoming SIP requests (timeout=%ds, max_triggers=%d)", timeout, max_triggers)

        try:
            start_time = time.time()
            trigger_count = 0

            while trigger_count < max_triggers and self._running:
                # 타임아웃 체크
                elapsed = time.time() - start_time
                if elapsed >= timeout:
                    logging.info("⏱️  Timeout reached (%.1fs)", elapsed)
                    result.status = "timeout"
                    break

                # 이벤트 처리 (dispatcher가 자동으로 핸들러 호출)
                remaining = timeout - elapsed
                time.sleep(min(0.5, remaining))

                # dispatcher의 통계 확인
                stats = self.dispatcher.get_stats()
                events_dispatched = stats.get("events_dispatched", 0)

                if events_dispatched > trigger_count:
                    trigger_count = events_dispatched
                    logging.info("✅ Trigger %d/%d processed", trigger_count, max_triggers)
                    result.transitions_triggered = trigger_count

                    if self.state_machine:
                        result.states_visited.append(self.state_machine.current_state.name)

        except KeyboardInterrupt:
            logging.info("⚠️  Interrupted by user")
            result.status = "interrupted"
        finally:
            self._running = False
            if self.dispatcher:
                stats = self.dispatcher.get_stats()
                result.metrics = {
                    "dispatcher_events_received": stats.get("events_received", 0),
                    "dispatcher_events_dispatched": stats.get("events_dispatched", 0),
                    "dispatcher_parse_errors": stats.get("parse_errors", 0),
                    "dispatcher_handler_errors": stats.get("handler_errors", 0),
                }
                self.dispatcher.stop()
                logging.info("📊 EventDispatcher stopped. Stats: %s", result.metrics)

        return result

    def _execute_hybrid(self, execution: dict) -> ScenarioResult:
        """하이브리드 (스니핑 + 순차) 실행."""
        result = ScenarioResult(status="success")

        # 스니퍼가 있으면 백그라운드로 시작
        if self.sniffer:
            if not self.sniffer.start():
                logging.warning("Failed to start sniffer, continuing without it")
            else:
                logging.info("Sniffer started in background")

        self._running = True

        try:
            # 순차 실행 (있으면)
            steps = execution.get("steps", [])
            if steps:
                seq_result = self._execute_sequence(execution)
                result.states_visited.extend(seq_result.states_visited)
                result.transitions_triggered += seq_result.transitions_triggered
                result.errors.extend(seq_result.errors)

                if seq_result.status != "success":
                    result.status = seq_result.status

            # 추가 대기 (스니핑 트리거용)
            wait_after = execution.get("wait_after", 0)
            if wait_after > 0 and self.sniffer:
                logging.info("Waiting %ds for additional triggers...", wait_after)
                time.sleep(wait_after)

        except KeyboardInterrupt:
            logging.info("Interrupted by user")
            result.status = "interrupted"
        finally:
            self._running = False
            if self.sniffer:
                self.sniffer.stop()

            result.metrics["triggers_detected"] = self._trigger_count

        return result

    def cleanup(self) -> None:
        """리소스 정리."""
        self._running = False

        if self.sniffer:
            self.sniffer.stop()

        if self.dispatcher:
            self.dispatcher.stop()

        if self.adb_controller and hasattr(self.adb_controller, 'cleanup'):
            self.adb_controller.cleanup()

        logging.info("ScenarioRunner cleanup completed")
