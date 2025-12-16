"""
IMS 컴포넌트 크래시 탐지 모니터.

사용 예:
    from monitor.crash_monitor import CrashMonitor

    monitor = CrashMonitor(containers=["pcscf", "scscf", "icscf"])
    monitor.start()

    # 퍼징 실행...

    crashes = monitor.get_crashes()
    monitor.stop()

    for crash in crashes:
        print(f"CRASH: {crash.container} at {crash.timestamp}")

지원 기능:
    - Docker 컨테이너 상태 모니터링
    - 컨테이너 내부 프로세스 상태 확인
    - 실시간 크래시 탐지 및 기록
    - 크래시 발생 시 로그 스냅샷 저장
"""

from __future__ import annotations

import json
import logging
import subprocess
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Callable, Dict, List, Optional


@dataclass
class CrashEvent:
    """크래시 이벤트 정보."""
    timestamp: datetime
    container: str
    crash_type: str  # "container_stopped", "process_died", "unhealthy", "oom"
    details: str
    logs_snapshot: str = ""
    previous_state: str = ""

    def to_dict(self) -> Dict:
        return {
            "timestamp": self.timestamp.isoformat(),
            "container": self.container,
            "crash_type": self.crash_type,
            "details": self.details,
            "logs_snapshot": self.logs_snapshot[:1000] if self.logs_snapshot else "",
        }


@dataclass
class ContainerState:
    """컨테이너 상태 정보."""
    name: str
    running: bool = False
    healthy: bool = True
    pid: int = 0
    exit_code: Optional[int] = None
    started_at: str = ""
    last_check: float = 0.0


class CrashMonitor:
    """Docker 컨테이너 크래시 모니터."""

    DEFAULT_CONTAINERS = ["pcscf", "scscf", "icscf", "pyhss"]
    CHECK_INTERVAL = 1.0  # 초

    def __init__(
        self,
        containers: Optional[List[str]] = None,
        check_interval: float = 1.0,
        crash_callback: Optional[Callable[[CrashEvent], None]] = None,
        log_dir: str = "logs/crashes",
    ):
        """
        Args:
            containers: 모니터링할 컨테이너 이름 리스트
            check_interval: 체크 간격 (초)
            crash_callback: 크래시 발생 시 호출될 콜백
            log_dir: 크래시 로그 저장 디렉토리
        """
        self.containers = containers or self.DEFAULT_CONTAINERS
        self.check_interval = check_interval
        self.crash_callback = crash_callback
        self.log_dir = Path(log_dir)

        self._states: Dict[str, ContainerState] = {}
        self._crashes: List[CrashEvent] = []
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()

    def _run_docker_cmd(self, args: List[str], timeout: float = 5.0) -> tuple[bool, str]:
        """Docker 명령 실행."""
        try:
            result = subprocess.run(
                ["docker"] + args,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            return result.returncode == 0, result.stdout.strip()
        except subprocess.TimeoutExpired:
            return False, "timeout"
        except FileNotFoundError:
            return False, "docker not found"
        except Exception as e:
            return False, str(e)

    def _get_container_state(self, container: str) -> ContainerState:
        """컨테이너 상태 조회."""
        state = ContainerState(name=container, last_check=time.time())

        # 컨테이너 상태 조회
        success, output = self._run_docker_cmd([
            "inspect",
            "--format",
            '{"Running":{{.State.Running}},"Pid":{{.State.Pid}},"ExitCode":{{.State.ExitCode}},"StartedAt":"{{.State.StartedAt}}","Health":"{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}"}',
            container,
        ])

        if success and output:
            try:
                data = json.loads(output)
                state.running = data.get("Running", False)
                state.pid = data.get("Pid", 0)
                state.exit_code = data.get("ExitCode")
                state.started_at = data.get("StartedAt", "")
                health = data.get("Health", "none")
                state.healthy = health in ("healthy", "none")
            except json.JSONDecodeError:
                pass

        return state

    def _get_container_logs(self, container: str, lines: int = 100) -> str:
        """컨테이너 최근 로그 가져오기."""
        success, output = self._run_docker_cmd([
            "logs",
            "--tail", str(lines),
            "--timestamps",
            container,
        ], timeout=10.0)
        return output if success else ""

    def _check_process_inside(self, container: str, process_name: str = "kamailio") -> bool:
        """컨테이너 내부 프로세스 확인."""
        success, output = self._run_docker_cmd([
            "exec", container,
            "pgrep", "-x", process_name,
        ])
        return success and bool(output.strip())

    def _detect_crash(self, container: str, prev_state: ContainerState, curr_state: ContainerState) -> Optional[CrashEvent]:
        """크래시 탐지."""
        # 컨테이너가 중지됨
        if prev_state.running and not curr_state.running:
            logs = self._get_container_logs(container, 200)
            return CrashEvent(
                timestamp=datetime.now(),
                container=container,
                crash_type="container_stopped",
                details=f"Container stopped. Exit code: {curr_state.exit_code}",
                logs_snapshot=logs,
                previous_state=f"running, pid={prev_state.pid}",
            )

        # 컨테이너가 재시작됨 (PID 변경)
        if prev_state.pid != 0 and curr_state.pid != 0 and prev_state.pid != curr_state.pid:
            if prev_state.started_at != curr_state.started_at:
                logs = self._get_container_logs(container, 200)
                return CrashEvent(
                    timestamp=datetime.now(),
                    container=container,
                    crash_type="container_restarted",
                    details=f"Container restarted. PID: {prev_state.pid} → {curr_state.pid}",
                    logs_snapshot=logs,
                    previous_state=f"pid={prev_state.pid}, started={prev_state.started_at}",
                )

        # 헬스체크 실패
        if prev_state.healthy and not curr_state.healthy:
            logs = self._get_container_logs(container, 100)
            return CrashEvent(
                timestamp=datetime.now(),
                container=container,
                crash_type="unhealthy",
                details="Container health check failed",
                logs_snapshot=logs,
                previous_state="healthy",
            )

        return None

    def _save_crash_log(self, crash: CrashEvent) -> Path:
        """크래시 로그 저장."""
        self.log_dir.mkdir(parents=True, exist_ok=True)
        timestamp = crash.timestamp.strftime("%Y%m%d-%H%M%S")
        log_file = self.log_dir / f"crash-{crash.container}-{timestamp}.json"

        with log_file.open("w", encoding="utf-8") as f:
            json.dump(crash.to_dict(), f, indent=2, ensure_ascii=False)

        # 전체 로그도 별도 저장
        if crash.logs_snapshot:
            logs_file = self.log_dir / f"crash-{crash.container}-{timestamp}.log"
            with logs_file.open("w", encoding="utf-8") as f:
                f.write(crash.logs_snapshot)

        return log_file

    def _monitor_loop(self):
        """모니터링 루프."""
        # 초기 상태 수집
        for container in self.containers:
            self._states[container] = self._get_container_state(container)

        while self._running:
            for container in self.containers:
                prev_state = self._states.get(container, ContainerState(name=container))
                curr_state = self._get_container_state(container)

                # 크래시 탐지
                crash = self._detect_crash(container, prev_state, curr_state)
                if crash:
                    with self._lock:
                        self._crashes.append(crash)

                    # 로그 저장
                    log_file = self._save_crash_log(crash)
                    logging.warning(
                        "🚨 CRASH DETECTED: %s (%s) - saved to %s",
                        container,
                        crash.crash_type,
                        log_file,
                    )

                    # 콜백 호출
                    if self.crash_callback:
                        try:
                            self.crash_callback(crash)
                        except Exception as e:
                            logging.error("Crash callback error: %s", e)

                # 상태 업데이트
                self._states[container] = curr_state

            time.sleep(self.check_interval)

    def start(self):
        """모니터링 시작."""
        if self._running:
            return

        self._running = True
        self._thread = threading.Thread(target=self._monitor_loop, daemon=True)
        self._thread.start()
        logging.info("Crash monitor started for containers: %s", self.containers)

    def stop(self):
        """모니터링 중지."""
        self._running = False
        if self._thread:
            self._thread.join(timeout=5.0)
            self._thread = None
        logging.info("Crash monitor stopped")

    def get_crashes(self) -> List[CrashEvent]:
        """탐지된 크래시 목록 반환."""
        with self._lock:
            return list(self._crashes)

    def get_current_states(self) -> Dict[str, ContainerState]:
        """현재 컨테이너 상태 반환."""
        return dict(self._states)

    def check_once(self) -> List[CrashEvent]:
        """일회성 체크 수행."""
        crashes = []
        for container in self.containers:
            state = self._get_container_state(container)
            if not state.running:
                logs = self._get_container_logs(container, 100)
                crashes.append(CrashEvent(
                    timestamp=datetime.now(),
                    container=container,
                    crash_type="not_running",
                    details=f"Container not running. Exit code: {state.exit_code}",
                    logs_snapshot=logs,
                ))
        return crashes

    def is_target_healthy(self) -> bool:
        """모든 대상 컨테이너가 정상인지 확인."""
        for container in self.containers:
            state = self._get_container_state(container)
            if not state.running:
                return False
        return True

    def wait_for_targets(self, timeout: float = 60.0) -> bool:
        """대상 컨테이너들이 준비될 때까지 대기."""
        start = time.time()
        while time.time() - start < timeout:
            if self.is_target_healthy():
                return True
            time.sleep(1.0)
        return False

    def report(self) -> str:
        """상태 리포트 생성."""
        lines = ["=== Crash Monitor Report ==="]

        # 현재 상태
        lines.append("\nContainer States:")
        for name, state in self._states.items():
            status = "✓ running" if state.running else "✗ stopped"
            health = "healthy" if state.healthy else "unhealthy"
            lines.append(f"  {name}: {status} ({health}, pid={state.pid})")

        # 크래시 기록
        with self._lock:
            if self._crashes:
                lines.append(f"\nDetected Crashes: {len(self._crashes)}")
                for crash in self._crashes:
                    lines.append(
                        f"  [{crash.timestamp.strftime('%H:%M:%S')}] "
                        f"{crash.container}: {crash.crash_type}"
                    )
            else:
                lines.append("\nNo crashes detected.")

        return "\n".join(lines)


def is_docker_available() -> bool:
    """Docker가 사용 가능한지 확인."""
    try:
        result = subprocess.run(
            ["docker", "info"],
            capture_output=True,
            timeout=5.0,
        )
        return result.returncode == 0
    except Exception:
        return False
