"""
퍼징 동안 단말 로그를 수집하기 위한 ADB 모니터.

사용 예:
    recorder = AdbLogcatRecorder()
    if is_device_connected():
        recorder.start()
        ... 퍼징 실행 ...
        recorder.stop()
"""

from __future__ import annotations

import datetime
import logging
import os
import subprocess
from pathlib import Path
from typing import Optional


def is_device_connected() -> bool:
    """
    adb 장치가 연결되어 있으면 True 반환.
    """
    try:
        out = subprocess.run(["adb", "devices"], capture_output=True, text=True, check=False)
    except FileNotFoundError:
        logging.warning("adb binary not found; skipping device detection.")
        return False

    for line in out.stdout.splitlines():
        if line.strip().endswith("\tdevice"):
            return True
    return False


class AdbLogcatRecorder:
    """
    adb logcat 녹화 관리 클래스.
    """

    def __init__(self, out_dir: str = "logs/adb", name_prefix: str = "fuzz") -> None:
        self.out_dir = Path(out_dir)
        self.name_prefix = name_prefix
        self.log_file: Optional[Path] = None
        self.proc: Optional[subprocess.Popen] = None

    def start(self) -> None:
        """
        adb logcat을 서브프로세스로 실행해 파일로 저장.
        """
        if self.proc:
            return

        timestamp = datetime.datetime.utcnow().strftime("%Y%m%d-%H%M%S")
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self.log_file = self.out_dir / f"{self.name_prefix}-{timestamp}.log"

        try:
            log_handle = self.log_file.open("w", encoding="utf-8")
            self.proc = subprocess.Popen(
                ["adb", "logcat"],
                stdout=log_handle,
                stderr=subprocess.STDOUT,
                env={**os.environ},
            )
            logging.info("Started adb logcat -> %s", self.log_file)
        except FileNotFoundError:
            logging.warning("adb binary not found; cannot start logcat recording.")
            self.log_file = None
            self.proc = None

    def stop(self) -> None:
        """
        실행 중인 adb logcat 프로세스를 중지.
        """
        if not self.proc:
            return

        proc = self.proc
        self.proc = None
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
        logging.info("Stopped adb logcat recorder.")
