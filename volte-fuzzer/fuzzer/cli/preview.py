"""
미리보기 기능.

시나리오 JSON에서 생성될 SIP 메시지 미리보기,
Stateful 시나리오 검증 및 시각화, 병렬 설정 미리보기 등.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

from fuzzer.generator import generate_messages

from .config import load_configs, is_stateful_scenario, load_stateful_config
from .utils import validate_stateful_scenario


def preview_messages(
    cfg_path: Path,
    ue_ip: Optional[str] = None,
    ue_port: Optional[int] = None,
    show_hex: bool = False,
    hex_header: Optional[str] = None,
) -> None:
    """
    시나리오에서 생성될 SIP 메시지 미리보기.

    Args:
        cfg_path: 시나리오 JSON 파일 경로
        ue_ip: 대상 IP 오버라이드 (옵션)
        ue_port: 대상 포트 오버라이드 (옵션)
        show_hex: hex dump 표시 여부
        hex_header: 특정 헤더만 hex dump할 경우 헤더 이름
    """
    configs = load_configs(cfg_path, ue_ip=ue_ip, ue_port=ue_port)
    print(f"Loaded {len(configs)} scenario(s) from {cfg_path}")

    for cfg_idx, cfg in enumerate(configs, start=1):
        messages = generate_messages(cfg)
        print(f"=== Scenario {cfg_idx}/{len(configs)} ===")
        print(f"Destination: {cfg['dst_ip']}:{cfg['dst_port']} | Messages: {len(messages)}")

        for idx, msg in enumerate(messages, start=1):
            print(f"--- Message {idx} ---")
            print(msg)

            if show_hex:
                _print_message_hex(msg, idx, hex_header)


def _print_message_hex(msg: str, idx: int, hex_header: Optional[str]) -> None:
    """메시지 hex dump 출력 헬퍼."""
    print(f"--- Hex Dump (Message {idx}) ---")

    if hex_header:
        # 특정 헤더만 hex dump
        for line in msg.split("\r\n"):
            if line.lower().startswith(hex_header.lower() + ":"):
                header_value = line.split(":", 1)[1].strip() if ":" in line else ""
                print(f"Header: {line}")
                print(f"Value bytes: {header_value.encode('utf-8').hex(' ')}")

                val_bytes = header_value.encode("utf-8")
                if len(val_bytes) > 0:
                    last_5 = val_bytes[-5:].hex(" ") if len(val_bytes) >= 5 else val_bytes.hex(" ")
                    print(f"Last 5 bytes: {last_5}")
                    print(f"Last byte: 0x{val_bytes[-1]:02x} ({repr(chr(val_bytes[-1]))})")
                break
    else:
        # 전체 메시지 hex dump (처음 200바이트)
        msg_bytes = msg.encode("utf-8")
        print(f"Total bytes: {len(msg_bytes)}")
        print("First 200 bytes hex:")

        for i in range(0, min(200, len(msg_bytes)), 16):
            chunk = msg_bytes[i : i + 16]
            hex_str = " ".join(f"{b:02x}" for b in chunk)
            ascii_str = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
            print(f"  {i:04x}: {hex_str:<48} {ascii_str}")

    print()


def preview_stateful_scenario(config: dict, cfg_path: Path) -> None:
    """
    Stateful 시나리오 미리보기 및 검증.

    Args:
        config: 로드된 시나리오 설정
        cfg_path: 파일 경로 (표시용)
    """
    metadata = config.get("metadata", {})
    context = config.get("context", {})
    sm_config = config.get("state_machine", {})
    execution = config.get("execution", {})
    exec_type = execution.get("type", "sequence")

    # 헤더
    print()
    print("STATEFUL SCENARIO PREVIEW")
    print("-" * 50)
    print(f"  Name: {metadata.get('name', cfg_path.stem)}")
    print(f"  Version: {metadata.get('version', 'N/A')}")
    print(f"  Description: {metadata.get('description', 'N/A')}")
    print()

    # Context 정보
    print("Context:")
    print(f"  Domain: {context.get('domain', 'N/A')}")
    print(f"  Caller: {context.get('caller', 'N/A')}")
    print(f"  Callee: {context.get('callee', 'N/A')}")
    print()

    # State Machine 정보
    _print_state_machine_info(sm_config)

    # Execution Plan
    _print_execution_plan(execution, exec_type)

    # 검증 수행
    print("Validation:")
    is_valid = validate_stateful_scenario(config)

    if is_valid:
        print("  Scenario is valid and ready to execute")
    else:
        print("  Scenario has validation errors (see above)")

    print("-" * 50)


def _print_state_machine_info(sm_config: dict) -> None:
    """상태 머신 정보 출력 헬퍼."""
    print("State Machine:")
    initial = sm_config.get("initial", "IDLE")
    transitions = sm_config.get("transitions", [])
    print(f"  Initial State: {initial}")
    print(f"  Transitions: {len(transitions)}")

    # 상태 목록 추출
    states = {initial}
    for trans in transitions:
        states.add(trans.get("from", ""))
        states.add(trans.get("to", ""))
    states.discard("")
    print(f"  States: {' -> '.join(sorted(states))}")
    print()

    # 전이 목록
    print("  Transition Map:")
    for idx, trans in enumerate(transitions, 1):
        from_s = trans.get("from", "?")
        to_s = trans.get("to", "?")
        trigger = trans.get("trigger", "?")
        action = trans.get("action", {})
        action_str = _format_action(action)
        print(f"    {idx:2}. {from_s} -> {to_s} ({trigger}){action_str}")
    print()


def _format_action(action: dict) -> str:
    """액션을 문자열로 포맷."""
    if not action:
        return ""

    action_type = action.get("type", "")
    if action_type == "sip":
        return f" [SIP:{action.get('method', '?')}]"
    elif action_type == "adb":
        return f" [ADB:{action.get('command', '?')}]"
    return ""


def _print_execution_plan(execution: dict, exec_type: str) -> None:
    """실행 계획 출력 헬퍼."""
    print(f"Execution Plan ({exec_type.upper()}):")

    if exec_type == "sequence":
        _print_sequence_steps(execution.get("steps", []))
    elif exec_type == "attack":
        _print_attack_config(execution)
    elif exec_type == "exploration":
        _print_exploration_config(execution)

    print()


def _print_sequence_steps(steps: list) -> None:
    """시퀀스 스텝 출력."""
    for idx, step in enumerate(steps, 1):
        if "trigger" in step:
            desc = step.get("description", "")
            print(f"    {idx:2}. [TRIGGER] {step['trigger']:<20} {desc}")
        elif "wait_for" in step:
            timeout = step.get("timeout", "?")
            desc = step.get("description", "")
            print(f"    {idx:2}. [WAIT]    {step['wait_for']:<20} timeout={timeout}s  {desc}")
        elif "delay" in step:
            delay = step.get("delay", 0)
            desc = step.get("description", "")
            print(f"    {idx:2}. [DELAY]   {delay}ms{' '*15} {desc}")


def _print_attack_config(execution: dict) -> None:
    """공격 설정 출력."""
    attack_type = execution.get("attack_type", "unknown")
    attack_config = execution.get("config", {})
    print(f"    Attack Type: {attack_type}")
    print("    Config:")
    for key, val in attack_config.items():
        print(f"      - {key}: {val}")


def _print_exploration_config(execution: dict) -> None:
    """탐색 설정 출력."""
    explore_config = execution.get("config", {})
    strategy = explore_config.get("strategy", "random_walk")
    print(f"    Strategy: {strategy}")
    print("    Config:")
    for key, val in explore_config.items():
        print(f"      - {key}: {val}")


def preview_parallel(
    cfg_path: Path,
    ue_ip: Optional[str] = None,
    ue_port: Optional[int] = None,
) -> None:
    """
    병렬 퍼징 설정 미리보기.

    Args:
        cfg_path: 시나리오 JSON 파일 경로
        ue_ip: 대상 IP 오버라이드 (옵션)
        ue_port: 대상 포트 오버라이드 (옵션)
    """
    with cfg_path.open() as handle:
        raw_config = json.load(handle)

    parallel_cfg = raw_config.get("parallel", {})
    workers = parallel_cfg.get("workers", 5)
    mode = parallel_cfg.get("mode", "scenarios")
    targets = raw_config.get("targets", [])
    defaults = raw_config.get("defaults", {})

    # 시나리오 추출
    if "sequence" in raw_config:
        scenarios = raw_config["sequence"]
    elif isinstance(raw_config, list):
        scenarios = raw_config
    else:
        scenarios = [raw_config]

    print("=== Parallel Fuzzing Configuration ===")
    print(f"Workers: {workers}")
    print(f"Mode: {mode}")
    print(f"Scenarios: {len(scenarios)}")
    print(f"Targets: {len(targets)}")

    # 태스크 수 계산
    task_count = _calculate_task_count(mode, scenarios, targets)
    print(f"Total Tasks: {task_count}")
    print()

    # 기본값 출력
    if defaults:
        print("--- Defaults ---")
        print(f"  dst_ip: {defaults.get('dst_ip', 'N/A')}")
        print(f"  dst_port: {defaults.get('dst_port', 'N/A')}")
        print(f"  transport: {defaults.get('transport', 'UDP')}")
        print()

    # 타겟 출력
    if targets:
        print("--- Targets ---")
        for idx, t in enumerate(targets, 1):
            print(f"  [{idx}] {t.get('dst_ip', '?')}:{t.get('dst_port', '?')}")
        print()

    # 시나리오 출력
    print("--- Scenarios ---")
    for idx, s in enumerate(scenarios, 1):
        name = s.get("name", f"scenario_{idx}")
        msg_type = s.get("type", defaults.get("type", "INVITE"))
        iterations = s.get("iterations", defaults.get("iterations", 1))
        print(f"  [{idx}] {name}: {msg_type} x {iterations} iterations")

    # 예상 실행 시간
    print()
    print(f"Estimated parallel execution with {workers} workers:")
    print(f"  - Sequential time: ~{task_count} tasks")
    print(f"  - Parallel time: ~{(task_count + workers - 1) // workers} batches")


def _calculate_task_count(mode: str, scenarios: list, targets: list) -> int:
    """태스크 수 계산."""
    if mode == "scenarios":
        return len(scenarios)
    elif mode == "targets":
        return len(targets) if targets else 1
    elif mode == "combined":
        return len(scenarios) * (len(targets) if targets else 1)
    return len(scenarios)


def run_preview_unified(args) -> None:
    """
    통합된 미리보기 함수 (legacy + stateful 지원).

    Args:
        args: argparse에서 파싱된 인자
    """
    cfg_paths = [Path(p) for p in args.config]

    for cfg_idx, cfg_path in enumerate(cfg_paths, start=1):
        if len(cfg_paths) > 1:
            print(f"\n{'='*50}")
            print(f"[Config {cfg_idx}/{len(cfg_paths)}] {cfg_path}")
            print(f"{'='*50}")

        # Stateful 모드 감지
        config = load_stateful_config(cfg_path)

        if is_stateful_scenario(config):
            preview_stateful_scenario(config, cfg_path)
        elif args.parallel and len(cfg_paths) == 1:
            preview_parallel(cfg_path, ue_ip=args.ue_ip, ue_port=args.ue_port)
        else:
            preview_messages(
                cfg_path,
                ue_ip=args.ue_ip,
                ue_port=args.ue_port,
                show_hex=args.hex,
                hex_header=args.hex_header,
            )
