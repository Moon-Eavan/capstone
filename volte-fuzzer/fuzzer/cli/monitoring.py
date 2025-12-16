"""
모니터링 관련 함수.

ADB logcat 기록, Docker 크래시 모니터링, Pcap 캡처 등
퍼징 세션 중 모니터링 기능을 담당.
"""

from __future__ import annotations

import logging
from datetime import datetime
from pathlib import Path
from typing import Optional

from monitor.adb_monitor import AdbLogcatRecorder, is_device_connected
from monitor.crash_monitor import CrashMonitor, is_docker_available
from monitor.pcap_capture import PcapCapture, DockerPcapCapture, is_tcpdump_available
from fuzzer.session import FuzzSession

LOG_DIR = Path("logs/sip")


def setup_logging() -> Path:
    """
    로깅 설정 및 로그 파일 생성.

    Returns:
        생성된 로그 파일 경로
    """
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    log_path = LOG_DIR / f"fuzz-{datetime.utcnow().strftime('%Y%m%d-%H%M%S')}.log"

    handlers = [
        logging.StreamHandler(),
        logging.FileHandler(log_path, encoding="utf-8"),
    ]
    logging.basicConfig(level=logging.INFO, format="%(message)s", handlers=handlers)
    return log_path


def start_recorder(
    with_adb: bool,
    session: Optional[FuzzSession] = None,
) -> Optional[AdbLogcatRecorder]:
    """
    ADB logcat 레코더 시작.

    Args:
        with_adb: ADB 모니터링 활성화 여부
        session: 퍼즈 세션 (로그 저장 경로 결정용)

    Returns:
        시작된 레코더 또는 None
    """
    if not with_adb:
        return None

    if not is_device_connected():
        logging.warning("ADB requested but no device detected; skipping logcat.")
        return None

    if session:
        recorder = AdbLogcatRecorder(
            out_dir=str(session.session_dir),
            name_prefix="adb",
        )
    else:
        recorder = AdbLogcatRecorder()

    recorder.start()
    return recorder


def start_crash_monitor(
    with_monitor: bool,
    containers: Optional[list[str]] = None,
    session: Optional[FuzzSession] = None,
) -> Optional[CrashMonitor]:
    """
    Docker 크래시 모니터 시작.

    Args:
        with_monitor: 크래시 모니터링 활성화 여부
        containers: 모니터링할 컨테이너 목록 (None이면 기본값 사용)
        session: 퍼즈 세션 (로그 저장 경로 결정용)

    Returns:
        시작된 모니터 또는 None
    """
    if not with_monitor:
        return None

    if not is_docker_available():
        logging.warning("Crash monitor requested but Docker not available; skipping.")
        return None

    if session:
        monitor = CrashMonitor(
            containers=containers,
            log_dir=str(session.crashes_dir),
        )
    else:
        monitor = CrashMonitor(containers=containers)

    monitor.start()
    logging.info("Crash monitor started for containers: %s", monitor.containers)
    return monitor


def stop_crash_monitor(monitor: Optional[CrashMonitor]) -> None:
    """
    크래시 모니터 중지 및 결과 출력.

    Args:
        monitor: 중지할 모니터 (None이면 무시)
    """
    if not monitor:
        return

    monitor.stop()
    crashes = monitor.get_crashes()

    if crashes:
        logging.warning("=" * 50)
        logging.warning("CRASH DETECTED: %d crash(es)", len(crashes))
        for crash in crashes:
            logging.warning(
                "  [%s] %s: %s - %s",
                crash.timestamp.strftime("%H:%M:%S"),
                crash.container,
                crash.crash_type,
                crash.details,
            )
        logging.warning("=" * 50)
    else:
        logging.info("No crashes detected during fuzzing session.")

    logging.info(monitor.report())


def start_pcap_capture(
    with_pcap: bool,
    interface: Optional[str] = None,
    use_docker: bool = False,
    session: Optional[FuzzSession] = None,
) -> Optional[PcapCapture]:
    """
    Pcap 캡처 시작.

    Args:
        with_pcap: Pcap 캡처 활성화 여부
        interface: 캡처할 네트워크 인터페이스 (None이면 자동)
        use_docker: Docker 내부에서 tcpdump 실행 여부
        session: 퍼즈 세션 (저장 경로 결정용)

    Returns:
        시작된 캡처 객체 또는 None
    """
    if not with_pcap:
        return None

    if not is_tcpdump_available() and not use_docker:
        logging.warning("Pcap capture requested but tcpdump not available; skipping.")
        return None

    if use_docker:
        if session:
            capture = DockerPcapCapture(
                container="pcscf",
                output_dir=str(session.session_dir),
                name_prefix="capture",
            )
        else:
            capture = DockerPcapCapture(container="pcscf")
    else:
        if session:
            capture = PcapCapture(
                interface=interface,
                output_dir=str(session.session_dir),
                name_prefix="capture",
            )
        else:
            capture = PcapCapture(interface=interface)

    if capture.start():
        logging.info("Pcap capture started -> %s", capture.pcap_file)
        return capture
    else:
        logging.warning("Failed to start pcap capture.")
        return None


def stop_pcap_capture(capture: Optional[PcapCapture]) -> None:
    """
    Pcap 캡처 중지 및 결과 출력.

    Args:
        capture: 중지할 캡처 객체 (None이면 무시)
    """
    if not capture:
        return

    capture.stop()
    logging.info(capture.report())
