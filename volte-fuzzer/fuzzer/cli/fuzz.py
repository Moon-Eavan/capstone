"""
퍼징 실행 로직.

단일/순차/병렬/Stateful 모드 퍼징 실행,
P-CSCF 경유 및 Dumpipe(직접 전송) 모드 지원.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Optional

from fuzzer.generator import generate_messages
from fuzzer.parallel import run_parallel_fuzz
from fuzzer.sender import send_messages, send_messages_with_response, ResponseStats
from fuzzer.dumpipe import DumpipeSender, DumpipeStats
from fuzzer.session import FuzzSession
from tools.ue_lookup import UELookup, check_ue_route, setup_ue_route

from .config import (
    load_configs,
    is_stateful_scenario,
    load_stateful_config,
    has_sniffer_enabled,
)
from .monitoring import (
    setup_logging,
    start_recorder,
    start_crash_monitor,
    stop_crash_monitor,
    start_pcap_capture,
    stop_pcap_capture,
)
from .utils import strip_header, print_packet_hex, print_response_details


def run_fuzz_unified(args) -> None:
    """
    통합된 퍼징 실행 함수.

    모드 결정:
    - stateful: JSON에 mode="stateful" 지정
    - 기본: dumpipe (P-CSCF 우회, UE 직접 전송)
    - --pcscf: P-CSCF 경유 모드
    - --parallel: 병렬 실행
    - --config 여러개: 순차 실행

    Args:
        args: argparse에서 파싱된 인자
    """
    cfg_paths = [Path(p) for p in args.config]
    is_pcscf_mode = args.pcscf
    is_parallel = args.parallel

    # 단일 config 모드 감지 (stateful)
    if len(cfg_paths) == 1:
        first_config = load_stateful_config(cfg_paths[0])

        # Stateful 모드 (통합: 응답 기반 + 스니핑 기반)
        if is_stateful_scenario(first_config):
            _run_stateful_workflow(args, cfg_paths[0], first_config)
            return

    # Legacy 모드 실행
    _run_legacy_workflow(args, cfg_paths, is_pcscf_mode, is_parallel)


def _run_stateful_workflow(args, cfg_path: Path, config: dict) -> None:
    """Stateful 모드 워크플로우."""
    setup_logging()
    logging.info("Detected stateful scenario: %s", cfg_path)

    session_name = config.get("metadata", {}).get("name", cfg_path.stem)
    session = FuzzSession.create(
        scenario_name=session_name,
        config_files=[str(cfg_path)],
        mode="stateful",
        target={
            "msisdn": getattr(args, "msisdn", None),
            "ue_ip": getattr(args, "ue_ip", None),
            "ue_port": getattr(args, "ue_port", 5060),
        },
        monitors={
            "adb": args.with_adb,
            "pcap": args.with_pcap,
            "crash": args.with_crash_monitor,
        },
    )

    # 모니터링 시작
    recorder = start_recorder(args.with_adb, session=session)
    crash_monitor = start_crash_monitor(args.with_crash_monitor, session=session)
    pcap_capture = start_pcap_capture(
        args.with_pcap,
        interface=args.pcap_interface,
        use_docker=args.pcap_docker,
        session=session,
    )

    try:
        run_stateful_mode(args, cfg_path, session)
    finally:
        if recorder:
            recorder.stop()
        stop_crash_monitor(crash_monitor)
        stop_pcap_capture(pcap_capture)
        session.close()
        logging.info("Session saved: %s", session.session_dir)


def _run_legacy_workflow(
    args,
    cfg_paths: list[Path],
    is_pcscf_mode: bool,
    is_parallel: bool,
) -> None:
    """Legacy 모드 워크플로우."""
    # 모드 문자열 결정
    if is_parallel:
        mode_str = "PARALLEL"
    elif len(cfg_paths) > 1:
        mode_str = "SEQUENTIAL"
    else:
        mode_str = "SINGLE"

    # 세션 이름 결정
    session_name = getattr(args, "session_name", None) or cfg_paths[0].stem

    # 세션 생성
    session = FuzzSession.create(
        scenario_name=session_name,
        config_files=[str(p) for p in cfg_paths],
        mode="pcscf" if is_pcscf_mode else "dumpipe",
        target={
            "msisdn": getattr(args, "msisdn", None),
            "ue_ip": getattr(args, "ue_ip", None),
            "ue_port": getattr(args, "ue_port", 5060),
        },
        monitors={
            "adb": args.with_adb,
            "pcap": args.with_pcap,
            "crash": args.with_crash_monitor,
        },
    )

    logging.info("Session: %s", session.session_dir)

    # 모드별 헤더 출력
    if is_pcscf_mode:
        logging.info("=" * 50)
        logging.info("P-CSCF MODE - %s", mode_str)
        logging.info("=" * 50)
    else:
        logging.info("=" * 50)
        logging.info("DUMPIPE MODE - %s (P-CSCF Bypass)", mode_str)
        logging.info("=" * 50)
        _setup_dumpipe_route(args, session)

    # 모니터링 시작
    recorder = start_recorder(args.with_adb, session=session)
    crash_monitor = start_crash_monitor(args.with_crash_monitor, session=session)
    pcap_capture = start_pcap_capture(
        args.with_pcap,
        interface=args.pcap_interface,
        use_docker=args.pcap_docker,
        session=session,
    )

    try:
        if is_parallel:
            run_parallel_mode(args, cfg_paths, is_pcscf_mode, session)
        elif len(cfg_paths) > 1:
            run_sequential_mode(args, cfg_paths, is_pcscf_mode, session)
        else:
            run_single_mode(args, cfg_paths[0], is_pcscf_mode, session)
    finally:
        if recorder:
            recorder.stop()
        stop_crash_monitor(crash_monitor)
        stop_pcap_capture(pcap_capture)
        session.close()
        logging.info("Session saved: %s", session.session_dir)


def _setup_dumpipe_route(args, session: FuzzSession) -> bool:
    """Dumpipe 모드 라우팅 설정."""
    if not check_ue_route():
        logging.warning("UE route (10.20.20.0/24) not found.")
        if args.setup_route:
            logging.info("Attempting to set up route...")
            if setup_ue_route():
                logging.info("Route added successfully.")
                return True
            else:
                logging.error("Failed to add route. Run with sudo or add manually.")
                return False
        else:
            logging.warning("Run with --setup-route to auto-configure.")
            return False

    # 타겟 확인
    if not args.msisdn and not args.ue_ip:
        logging.error("Dumpipe mode requires --msisdn or --ue-ip")
        logging.error("Or use --pcscf for P-CSCF proxy mode")
        session.close()
        return False

    return True


def run_single_mode(
    args,
    cfg_path: Path,
    is_pcscf_mode: bool,
    session: FuzzSession,
) -> None:
    """
    단일 config 실행.

    Args:
        args: argparse 인자
        cfg_path: 시나리오 JSON 경로
        is_pcscf_mode: P-CSCF 경유 모드 여부
        session: 퍼즈 세션
    """
    configs = load_configs(cfg_path, ue_ip=args.ue_ip, ue_port=args.ue_port)

    if is_pcscf_mode:
        _run_pcscf_single(args, cfg_path, configs, session)
    else:
        run_dumpipe_single(args, cfg_path, configs, session)


def _run_pcscf_single(
    args,
    cfg_path: Path,
    configs: list[dict],
    session: FuzzSession,
) -> None:
    """P-CSCF 경유 단일 실행."""
    all_results = []

    for idx, cfg in enumerate(configs, start=1):
        logging.info("[Scenario %d/%d] %s", idx, len(configs), cfg_path)
        messages = generate_messages(cfg)
        logging.info(
            "Generated %d messages -> %s:%d",
            len(messages),
            cfg["dst_ip"],
            cfg["dst_port"],
        )

        if args.with_response:
            results = send_messages_with_response(
                messages,
                dst_ip=cfg["dst_ip"],
                dst_port=int(cfg["dst_port"]),
                transport=str(cfg.get("transport", "UDP")),
                delay_ms=int(cfg.get("delay_ms", 0)),
                response_timeout=float(cfg.get("response_timeout", 2.0)),
            )
            all_results.extend(results)
        else:
            send_messages(
                messages,
                dst_ip=cfg["dst_ip"],
                dst_port=int(cfg["dst_port"]),
                transport=str(cfg.get("transport", "UDP")),
                delay_ms=int(cfg.get("delay_ms", 0)),
            )

    if args.with_response and all_results:
        stats = ResponseStats.from_results(all_results)
        logging.info("\n%s", stats.report())

        session.update_stats({
            "total_sent": stats.total_sent,
            "total_responses": stats.total_responses,
            "total_timeouts": stats.total_timeouts,
            "total_errors": stats.total_errors,
            "response_codes": stats.response_codes,
            "avg_rtt_ms": stats.avg_rtt_ms,
        })


def run_dumpipe_single(
    args,
    cfg_path: Path,
    configs: list[dict],
    session: FuzzSession,
) -> None:
    """
    Dumpipe 단일 실행.

    Args:
        args: argparse 인자
        cfg_path: 시나리오 JSON 경로
        configs: 로드된 시나리오 설정 리스트
        session: 퍼즈 세션
    """
    # 타겟 IP 결정
    target_ip, target_port, target_msisdn = _resolve_target(args)
    if not target_ip:
        return

    logging.info("Target: %s:%d", target_ip, target_port)

    for idx, cfg in enumerate(configs, start=1):
        logging.info("[Scenario %d/%d] %s", idx, len(configs), cfg_path)
        messages = generate_messages(cfg)
        logging.info("Generated %d messages", len(messages))

        # X-Probe-Id 제거
        if not args.keep_probe_id:
            messages = [strip_header(msg, "X-Probe-Id") for msg in messages]

        # 패킷 출력
        if args.show_packet:
            for i, msg in enumerate(messages, start=1):
                print(f"\n[Message {i}/{len(messages)}]")
                print_packet_hex(msg, header_filter="Authentication-Info")

        # 세션에 전송 패킷 로깅
        target_info = f"{target_ip}:{target_port}"
        for i, msg in enumerate(messages, start=1):
            session.log_sent_packet(i, msg, target_info)

        # 응답 대기 여부
        wait_response = (
            getattr(args, "with_response", False) or cfg.get("wait_response", False)
        )

        # 전송
        sender = DumpipeSender(auto_route=False)
        results = sender.send_messages_dumpipe(
            messages,
            ue_ip=target_ip,
            ue_port=target_port,
            delay_ms=cfg.get("delay_ms", 0),
            wait_response=wait_response,
        )

        # 결과 로깅
        _log_dumpipe_results(results, session, target_info)

        # 통계 출력
        stats = DumpipeStats.from_results(results)
        logging.info("\n%s", stats.report())

        session.update_stats({
            "total_sent": stats.total_sent,
            "total_responses": stats.total_responses,
            "total_timeouts": stats.total_timeouts,
            "total_errors": stats.total_failed,
            "response_codes": stats.response_codes,
            "avg_rtt_ms": stats.avg_rtt_ms,
        })

        if wait_response:
            print_response_details(results)


def _resolve_target(args) -> tuple[Optional[str], int, Optional[str]]:
    """타겟 IP/포트 결정."""
    target_ip = args.ue_ip
    target_port = args.ue_port or 5060
    target_msisdn = args.msisdn

    if not target_ip and target_msisdn:
        logging.info("Looking up UE IP for MSISDN: %s", target_msisdn)
        lookup = UELookup()
        contact = lookup.get_ue_contact(target_msisdn)

        if contact:
            target_ip = contact.contact_ip
            target_port = contact.contact_port
            logging.info(
                "Found UE: %s -> %s:%d",
                target_msisdn,
                target_ip,
                target_port,
            )
        else:
            logging.error("UE not found for MSISDN: %s", target_msisdn)
            return None, target_port, target_msisdn

    return target_ip, target_port, target_msisdn


def _log_dumpipe_results(results: list, session: FuzzSession, target_info: str) -> None:
    """Dumpipe 결과를 세션에 로깅."""
    for r in results:
        if r.response_data:
            session.log_response(
                r.message_index,
                r.response_data,
                source_info=f"{r.target_ip}:{r.target_port}",
                rtt_ms=r.rtt_ms,
                response_code=r.response.code if r.response else None,
            )
        elif r.error:
            session.log_error(r.message_index, r.error, target_info)
        elif r.success and not r.response_data:
            session.log_timeout(r.message_index, target_info)


def run_sequential_mode(
    args,
    cfg_paths: list[Path],
    is_pcscf_mode: bool,
    session: FuzzSession,
) -> None:
    """
    순차 모드 (여러 config 파일).

    Args:
        args: argparse 인자
        cfg_paths: 시나리오 JSON 경로 리스트
        is_pcscf_mode: P-CSCF 경유 모드 여부
        session: 퍼즈 세션
    """
    for cfg_idx, cfg_path in enumerate(cfg_paths, start=1):
        logging.info("")
        logging.info("=" * 40)
        logging.info("[Config %d/%d] %s", cfg_idx, len(cfg_paths), cfg_path)
        logging.info("=" * 40)

        configs = load_configs(cfg_path, ue_ip=args.ue_ip, ue_port=args.ue_port)

        if is_pcscf_mode:
            for s_idx, cfg in enumerate(configs, start=1):
                messages = generate_messages(cfg)
                logging.info(
                    "[Scenario %d/%d] Generated %d messages",
                    s_idx,
                    len(configs),
                    len(messages),
                )
                send_messages(
                    messages,
                    dst_ip=cfg["dst_ip"],
                    dst_port=int(cfg["dst_port"]),
                    transport=str(cfg.get("transport", "UDP")),
                    delay_ms=int(cfg.get("delay_ms", 0)),
                )
        else:
            run_dumpipe_single(args, cfg_path, configs, session)


def run_parallel_mode(
    args,
    cfg_paths: list[Path],
    is_pcscf_mode: bool,
    session: FuzzSession,
) -> None:
    """
    병렬 모드.

    Args:
        args: argparse 인자
        cfg_paths: 시나리오 JSON 경로 리스트
        is_pcscf_mode: P-CSCF 경유 모드 여부
        session: 퍼즈 세션
    """
    if len(cfg_paths) > 1:
        logging.warning("Parallel mode with multiple configs: using first config only")

    cfg_path = cfg_paths[0]

    with cfg_path.open() as handle:
        raw_config = json.load(handle)

    if "parallel" not in raw_config:
        raw_config["parallel"] = {}
    raw_config["parallel"]["workers"] = args.workers
    raw_config["parallel"]["mode"] = args.parallel_mode

    if is_pcscf_mode:
        stats = run_parallel_fuzz(raw_config, ue_ip=args.ue_ip, ue_port=args.ue_port)
        print(stats.report())
        logging.info("\n%s", stats.report())
    else:
        # Dumpipe 병렬 미지원, 단일로 폴백
        logging.warning(
            "Dumpipe parallel mode not yet implemented. Running single mode."
        )
        configs = load_configs(cfg_path, ue_ip=args.ue_ip, ue_port=args.ue_port)
        run_dumpipe_single(args, cfg_path, configs, session)


def run_stateful_mode(args, cfg_path: Path, session: FuzzSession) -> None:
    """
    Stateful 시나리오 실행 (ScenarioRunner 기반).

    Args:
        args: argparse 인자
        cfg_path: 시나리오 JSON 경로
        session: 퍼즈 세션
    """
    from fuzzer.runner import ScenarioRunner

    config = load_stateful_config(cfg_path)
    metadata = config.get("metadata", {})
    execution = config.get("execution", {})
    exec_type = execution.get("type", "sequence")

    logging.info("=" * 50)
    logging.info("STATEFUL MODE - %s", exec_type.upper())
    logging.info("Scenario: %s", metadata.get("name", cfg_path.stem))
    logging.info("=" * 50)

    runner = ScenarioRunner(
        config=config,
        ue_ip=getattr(args, "ue_ip", None),
        ue_port=getattr(args, "ue_port", 5060),
        msisdn=getattr(args, "msisdn", None),
        with_adb=args.with_adb,
        session=session,
    )

    try:
        result = runner.execute()
        logging.info("Stateful execution completed: %s", result.get("status", "unknown"))

        session.update_stats({
            "mode": "stateful",
            "exec_type": exec_type,
            "result": result,
        })
    finally:
        runner.cleanup()


