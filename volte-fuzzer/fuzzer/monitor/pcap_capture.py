"""
SIP 트래픽 Pcap 캡처 모듈.

사용 예:
    from monitor.pcap_capture import PcapCapture

    capture = PcapCapture(interface="any", filter="port 5060")
    capture.start()

    # 퍼징 실행...

    capture.stop()
    print(f"Saved to: {capture.pcap_file}")

지원 기능:
    - tcpdump 기반 패킷 캡처
    - Docker 네트워크 인터페이스 자동 탐지
    - SIP 포트 필터링
    - 캡처 파일 자동 저장
"""

from __future__ import annotations

import logging
import os
import shutil
import subprocess
import threading
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import List, Optional


@dataclass
class CaptureStats:
    """캡처 통계."""
    packets_captured: int = 0
    file_size_bytes: int = 0
    duration_seconds: float = 0.0
    start_time: Optional[datetime] = None
    end_time: Optional[datetime] = None


class PcapCapture:
    """Pcap 캡처 관리자."""

    DEFAULT_FILTER = "port 5060 or port 4060 or port 6060"
    DEFAULT_INTERFACE = "any"

    def __init__(
        self,
        interface: Optional[str] = None,
        filter_expr: Optional[str] = None,
        output_dir: str = "logs/pcap",
        name_prefix: str = "fuzz",
        snaplen: int = 65535,
        buffer_size: int = 4096,
    ):
        """
        Args:
            interface: 캡처 인터페이스 (None이면 자동 탐지)
            filter_expr: BPF 필터 표현식
            output_dir: 출력 디렉토리
            name_prefix: 파일명 접두사
            snaplen: 패킷당 최대 캡처 바이트
            buffer_size: 버퍼 크기 (KB)
        """
        self.interface = interface or self._detect_interface()
        self.filter_expr = filter_expr or self.DEFAULT_FILTER
        self.output_dir = Path(output_dir)
        self.name_prefix = name_prefix
        self.snaplen = snaplen
        self.buffer_size = buffer_size

        self.pcap_file: Optional[Path] = None
        self._proc: Optional[subprocess.Popen] = None
        self._stats = CaptureStats()
        self._running = False

    def _detect_interface(self) -> str:
        """Docker 브릿지 인터페이스 자동 탐지."""
        # Docker 네트워크 브릿지 찾기
        try:
            result = subprocess.run(
                ["docker", "network", "inspect", "docker_open5gs_default", "-f", "{{.Id}}"],
                capture_output=True,
                text=True,
                timeout=5.0,
            )
            if result.returncode == 0 and result.stdout.strip():
                network_id = result.stdout.strip()[:12]
                bridge_name = f"br-{network_id}"
                # 인터페이스 존재 확인
                if Path(f"/sys/class/net/{bridge_name}").exists():
                    logging.info("Detected Docker bridge interface: %s", bridge_name)
                    return bridge_name
        except Exception:
            pass

        # 기본값
        return self.DEFAULT_INTERFACE

    def _find_tcpdump(self) -> Optional[str]:
        """tcpdump 바이너리 경로 찾기."""
        # 일반적인 경로들
        paths = [
            "/usr/sbin/tcpdump",
            "/usr/bin/tcpdump",
            "/sbin/tcpdump",
            shutil.which("tcpdump"),
        ]
        for path in paths:
            if path and Path(path).exists():
                return path
        return None

    def _get_tcpdump_cmd(self) -> List[str]:
        """tcpdump 명령 생성."""
        tcpdump = self._find_tcpdump()
        if not tcpdump:
            raise RuntimeError("tcpdump not found. Install with: brew install tcpdump (macOS) or apt install tcpdump (Linux)")

        cmd = [
            tcpdump,
            "-i", self.interface,
            "-s", str(self.snaplen),
            "-w", str(self.pcap_file),
            "-U",  # 패킷 즉시 쓰기
        ]

        # 버퍼 크기 (Linux에서만)
        if os.uname().sysname == "Linux":
            cmd.extend(["-B", str(self.buffer_size)])

        # 필터
        if self.filter_expr:
            cmd.append(self.filter_expr)

        return cmd

    def start(self) -> bool:
        """캡처 시작."""
        if self._running:
            logging.warning("Capture already running")
            return True

        # 출력 디렉토리 생성
        self.output_dir.mkdir(parents=True, exist_ok=True)

        # 파일명 생성
        timestamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        self.pcap_file = self.output_dir / f"{self.name_prefix}-{timestamp}.pcap"

        try:
            cmd = self._get_tcpdump_cmd()
            logging.info("Starting pcap capture: %s", " ".join(cmd))

            # tcpdump 실행 (권한 필요할 수 있음)
            self._proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env={**os.environ},
            )

            # 시작 확인
            time.sleep(0.5)
            if self._proc.poll() is not None:
                _, stderr = self._proc.communicate()
                error_msg = stderr.decode("utf-8", errors="ignore")
                logging.error("tcpdump failed to start: %s", error_msg)

                # 권한 문제 안내
                if "permission denied" in error_msg.lower() or "operation not permitted" in error_msg.lower():
                    logging.error(
                        "Permission denied. Try:\n"
                        "  - Run with sudo\n"
                        "  - On macOS: sudo tcpdump -i %s (first time grants permission)\n"
                        "  - On Linux: sudo setcap cap_net_raw+ep $(which tcpdump)",
                        self.interface,
                    )
                return False

            self._running = True
            self._stats.start_time = datetime.now()
            logging.info("Pcap capture started → %s", self.pcap_file)
            return True

        except Exception as e:
            logging.error("Failed to start pcap capture: %s", e)
            return False

    def stop(self) -> CaptureStats:
        """캡처 중지."""
        if not self._running or not self._proc:
            return self._stats

        self._running = False
        self._stats.end_time = datetime.now()

        try:
            # 정상 종료 시도
            self._proc.terminate()
            try:
                self._proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait()

            # 통계 수집
            if self.pcap_file and self.pcap_file.exists():
                self._stats.file_size_bytes = self.pcap_file.stat().st_size
                self._stats.packets_captured = self._count_packets()

            if self._stats.start_time and self._stats.end_time:
                self._stats.duration_seconds = (
                    self._stats.end_time - self._stats.start_time
                ).total_seconds()

            logging.info(
                "Pcap capture stopped: %d packets, %.1f KB, %.1fs",
                self._stats.packets_captured,
                self._stats.file_size_bytes / 1024,
                self._stats.duration_seconds,
            )

        except Exception as e:
            logging.error("Error stopping pcap capture: %s", e)

        self._proc = None
        return self._stats

    def _count_packets(self) -> int:
        """캡처된 패킷 수 카운트."""
        if not self.pcap_file or not self.pcap_file.exists():
            return 0

        try:
            # capinfos 사용 시도
            result = subprocess.run(
                ["capinfos", "-c", str(self.pcap_file)],
                capture_output=True,
                text=True,
                timeout=10.0,
            )
            if result.returncode == 0:
                for line in result.stdout.split("\n"):
                    if "Number of packets" in line:
                        return int(line.split(":")[-1].strip())
        except Exception:
            pass

        try:
            # tcpdump -r로 카운트
            result = subprocess.run(
                ["tcpdump", "-r", str(self.pcap_file), "-c", "0", "-q"],
                capture_output=True,
                text=True,
                timeout=30.0,
            )
            # stderr에서 패킷 수 추출
            for line in result.stderr.split("\n"):
                if "packets" in line:
                    parts = line.split()
                    if parts and parts[0].isdigit():
                        return int(parts[0])
        except Exception:
            pass

        return 0

    def is_running(self) -> bool:
        """캡처 실행 중인지 확인."""
        if not self._proc:
            return False
        return self._proc.poll() is None

    def get_stats(self) -> CaptureStats:
        """현재 통계 반환."""
        if self._running and self.pcap_file and self.pcap_file.exists():
            self._stats.file_size_bytes = self.pcap_file.stat().st_size
        return self._stats

    def report(self) -> str:
        """캡처 리포트 생성."""
        stats = self.get_stats()
        lines = [
            "=== Pcap Capture Report ===",
            f"Interface: {self.interface}",
            f"Filter: {self.filter_expr}",
            f"File: {self.pcap_file or 'N/A'}",
            f"Status: {'Running' if self.is_running() else 'Stopped'}",
            f"Packets: {stats.packets_captured}",
            f"File Size: {stats.file_size_bytes / 1024:.1f} KB",
            f"Duration: {stats.duration_seconds:.1f}s",
        ]
        return "\n".join(lines)


class DockerPcapCapture(PcapCapture):
    """Docker 컨테이너 내부에서 tcpdump 실행."""

    def __init__(
        self,
        container: str = "pcscf",
        filter_expr: Optional[str] = None,
        output_dir: str = "logs/pcap",
        name_prefix: str = "fuzz",
    ):
        """
        Args:
            container: tcpdump를 실행할 컨테이너 이름
            filter_expr: BPF 필터 표현식
            output_dir: 로컬 출력 디렉토리
            name_prefix: 파일명 접두사
        """
        super().__init__(
            interface="any",
            filter_expr=filter_expr,
            output_dir=output_dir,
            name_prefix=name_prefix,
        )
        self.container = container
        self._container_pcap_path = "/tmp/capture.pcap"

    def start(self) -> bool:
        """컨테이너 내부에서 캡처 시작."""
        if self._running:
            return True

        self.output_dir.mkdir(parents=True, exist_ok=True)
        timestamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        self.pcap_file = self.output_dir / f"{self.name_prefix}-{timestamp}.pcap"

        try:
            cmd = [
                "docker", "exec", "-d", self.container,
                "tcpdump",
                "-i", "any",
                "-s", str(self.snaplen),
                "-w", self._container_pcap_path,
                "-U",
            ]
            if self.filter_expr:
                cmd.append(self.filter_expr)

            logging.info("Starting Docker pcap capture in %s: %s", self.container, " ".join(cmd))

            result = subprocess.run(cmd, capture_output=True, text=True, timeout=10.0)
            if result.returncode != 0:
                logging.error("Failed to start tcpdump in container: %s", result.stderr)
                return False

            self._running = True
            self._stats.start_time = datetime.now()
            logging.info("Docker pcap capture started in %s", self.container)
            return True

        except Exception as e:
            logging.error("Failed to start Docker pcap capture: %s", e)
            return False

    def stop(self) -> CaptureStats:
        """캡처 중지 및 파일 복사."""
        if not self._running:
            return self._stats

        self._running = False
        self._stats.end_time = datetime.now()

        try:
            # tcpdump 중지
            subprocess.run(
                ["docker", "exec", self.container, "pkill", "-SIGINT", "tcpdump"],
                capture_output=True,
                timeout=5.0,
            )
            time.sleep(1.0)

            # 파일 복사
            subprocess.run(
                ["docker", "cp", f"{self.container}:{self._container_pcap_path}", str(self.pcap_file)],
                capture_output=True,
                timeout=30.0,
            )

            # 컨테이너 내부 파일 삭제
            subprocess.run(
                ["docker", "exec", self.container, "rm", "-f", self._container_pcap_path],
                capture_output=True,
                timeout=5.0,
            )

            if self.pcap_file.exists():
                self._stats.file_size_bytes = self.pcap_file.stat().st_size
                self._stats.packets_captured = self._count_packets()

            if self._stats.start_time and self._stats.end_time:
                self._stats.duration_seconds = (
                    self._stats.end_time - self._stats.start_time
                ).total_seconds()

            logging.info(
                "Docker pcap capture stopped: %s (%d packets, %.1f KB)",
                self.pcap_file,
                self._stats.packets_captured,
                self._stats.file_size_bytes / 1024,
            )

        except Exception as e:
            logging.error("Error stopping Docker pcap capture: %s", e)

        return self._stats


def is_tcpdump_available() -> bool:
    """tcpdump가 사용 가능한지 확인."""
    return shutil.which("tcpdump") is not None


def get_available_interfaces() -> List[str]:
    """사용 가능한 네트워크 인터페이스 목록."""
    interfaces = []

    try:
        # Linux
        net_dir = Path("/sys/class/net")
        if net_dir.exists():
            interfaces = [d.name for d in net_dir.iterdir() if d.is_symlink() or d.is_dir()]
    except Exception:
        pass

    if not interfaces:
        try:
            # macOS / BSD
            result = subprocess.run(
                ["ifconfig", "-l"],
                capture_output=True,
                text=True,
                timeout=5.0,
            )
            if result.returncode == 0:
                interfaces = result.stdout.strip().split()
        except Exception:
            pass

    return interfaces
