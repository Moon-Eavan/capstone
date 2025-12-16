"""
퍼징 세션 관리 모듈.

한 번의 퍼징 실행에 대한 모든 로그와 데이터를 세션 디렉터리에 통합 저장합니다.

사용 예:
    from fuzzer.session import FuzzSession

    with FuzzSession.create("cve2025-20727") as session:
        # 전송 패킷 로깅
        session.log_sent_packet(1, sip_message)

        # 응답 패킷 로깅
        session.log_response(1, response_bytes)

        # 세션 디렉터리 경로 사용
        adb_recorder = AdbLogcatRecorder(out_dir=str(session.session_dir))
        pcap_capture = PcapCapture(output_dir=str(session.session_dir))

디렉터리 구조:
    logs/sessions/{scenario_name}_{YYYYMMDD-HHMMSS}/
    ├── session.json          # 세션 메타데이터
    ├── sent_packets.log      # 전송한 SIP 패킷
    ├── responses.log         # 응답받은 SIP 패킷
    ├── fuzz.log              # 실행 로그
    ├── capture.pcap          # 패킷 캡처 (pcap_capture 사용 시)
    ├── adb.log               # ADB logcat (adb_monitor 사용 시)
    └── crashes/              # 크래시 로그 (crash_monitor 사용 시)
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional


@dataclass
class SessionStats:
    """세션 통계."""
    total_sent: int = 0
    total_responses: int = 0
    total_timeouts: int = 0
    total_errors: int = 0
    response_codes: Dict[int, int] = field(default_factory=dict)
    avg_rtt_ms: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "total_sent": self.total_sent,
            "total_responses": self.total_responses,
            "total_timeouts": self.total_timeouts,
            "total_errors": self.total_errors,
            "response_codes": {str(k): v for k, v in self.response_codes.items()},
            "avg_rtt_ms": round(self.avg_rtt_ms, 2),
        }


@dataclass
class FuzzSession:
    """퍼징 세션 관리 클래스."""

    name: str
    start_time: datetime
    session_dir: Path
    config_files: List[str] = field(default_factory=list)
    mode: str = "dumpipe"
    target: Dict[str, Any] = field(default_factory=dict)
    monitors: Dict[str, bool] = field(default_factory=dict)
    stats: SessionStats = field(default_factory=SessionStats)
    end_time: Optional[datetime] = None

    # 파일 핸들
    _sent_file: Optional[Any] = field(default=None, repr=False)
    _response_file: Optional[Any] = field(default=None, repr=False)
    _log_handler: Optional[logging.FileHandler] = field(default=None, repr=False)
    _closed: bool = field(default=False, repr=False)

    @classmethod
    def create(
        cls,
        scenario_name: str,
        base_dir: str = "logs/sessions",
        config_files: Optional[List[str]] = None,
        mode: str = "dumpipe",
        target: Optional[Dict[str, Any]] = None,
        monitors: Optional[Dict[str, bool]] = None,
    ) -> "FuzzSession":
        """
        새 퍼징 세션 생성.

        Args:
            scenario_name: 시나리오 이름 (디렉터리 이름에 사용)
            base_dir: 세션 디렉터리의 상위 디렉터리
            config_files: 사용된 설정 파일 목록
            mode: 퍼징 모드 (dumpipe, pcscf)
            target: 타겟 정보 (msisdn, ip, port 등)
            monitors: 활성화된 모니터 정보

        Returns:
            FuzzSession 인스턴스
        """
        start_time = datetime.utcnow()

        # 시나리오 이름 정리 (파일 시스템 안전)
        safe_name = cls._sanitize_name(scenario_name)
        timestamp = start_time.strftime("%Y%m%d-%H%M%S")
        session_id = f"{safe_name}_{timestamp}"

        # 세션 디렉터리 생성
        session_dir = Path(base_dir) / session_id
        session_dir.mkdir(parents=True, exist_ok=True)

        # crashes 서브디렉터리 미리 생성
        (session_dir / "crashes").mkdir(exist_ok=True)

        session = cls(
            name=scenario_name,
            start_time=start_time,
            session_dir=session_dir,
            config_files=config_files or [],
            mode=mode,
            target=target or {},
            monitors=monitors or {},
        )

        # 파일 핸들 열기
        session._open_files()

        logging.info("Session created: %s", session_dir)
        return session

    @staticmethod
    def _sanitize_name(name: str) -> str:
        """파일 시스템에 안전한 이름으로 변환."""
        # 경로 구분자와 특수문자 제거
        safe = re.sub(r'[<>:"/\\|?*]', '_', name)
        # 공백을 언더스코어로
        safe = re.sub(r'\s+', '_', safe)
        # 연속된 언더스코어 정리
        safe = re.sub(r'_+', '_', safe)
        # 앞뒤 언더스코어 제거
        safe = safe.strip('_')
        return safe or "unnamed"

    def _open_files(self) -> None:
        """로그 파일 핸들 열기."""
        # 전송 패킷 로그
        self._sent_file = open(
            self.session_dir / "sent_packets.log",
            "w",
            encoding="utf-8",
        )

        # 응답 패킷 로그
        self._response_file = open(
            self.session_dir / "responses.log",
            "w",
            encoding="utf-8",
        )

        # 실행 로그 핸들러 추가
        log_file = self.session_dir / "fuzz.log"
        self._log_handler = logging.FileHandler(log_file, encoding="utf-8")
        self._log_handler.setFormatter(logging.Formatter("%(asctime)s - %(message)s"))
        logging.getLogger().addHandler(self._log_handler)

    def log_sent_packet(self, index: int, message: str, target_info: str = "") -> None:
        """
        전송한 SIP 패킷 로깅.

        Args:
            index: 메시지 인덱스
            message: SIP 메시지 원본
            target_info: 타겟 정보 (예: "10.20.20.2:5060")
        """
        if self._closed or not self._sent_file:
            return

        self.stats.total_sent += 1

        timestamp = datetime.utcnow().isoformat()
        header = f"\n{'='*60}\n[{index}] {timestamp}"
        if target_info:
            header += f" → {target_info}"
        header += f"\n{'='*60}\n"

        self._sent_file.write(header)
        self._sent_file.write(message)
        self._sent_file.write("\n")
        self._sent_file.flush()

    def log_response(
        self,
        index: int,
        response_data: bytes,
        source_info: str = "",
        rtt_ms: Optional[float] = None,
        response_code: Optional[int] = None,
    ) -> None:
        """
        응답받은 SIP 패킷 로깅.

        Args:
            index: 메시지 인덱스 (요청과 매칭)
            response_data: 응답 원본 바이트
            source_info: 응답 소스 정보 (예: "10.20.20.2:5060")
            rtt_ms: RTT (밀리초)
            response_code: SIP 응답 코드
        """
        if self._closed or not self._response_file:
            return

        self.stats.total_responses += 1

        if response_code:
            self.stats.response_codes[response_code] = (
                self.stats.response_codes.get(response_code, 0) + 1
            )

        timestamp = datetime.utcnow().isoformat()
        header = f"\n{'='*60}\n[{index}] {timestamp}"
        if source_info:
            header += f" ← {source_info}"
        if rtt_ms:
            header += f" (RTT: {rtt_ms:.1f}ms)"
        if response_code:
            header += f" [{response_code}]"
        header += f"\n{'='*60}\n"

        self._response_file.write(header)

        # 바이트를 텍스트로 디코딩 시도
        try:
            text = response_data.decode("utf-8", errors="replace")
            self._response_file.write(text)
        except Exception:
            # 바이너리로 hex dump
            self._response_file.write(f"[Binary: {len(response_data)} bytes]\n")
            self._response_file.write(response_data.hex())

        self._response_file.write("\n")
        self._response_file.flush()

    def log_timeout(self, index: int, target_info: str = "") -> None:
        """타임아웃 로깅."""
        if self._closed or not self._response_file:
            return

        self.stats.total_timeouts += 1

        timestamp = datetime.utcnow().isoformat()
        self._response_file.write(
            f"\n[{index}] {timestamp} ← {target_info} [TIMEOUT]\n"
        )
        self._response_file.flush()

    def log_error(self, index: int, error: str, target_info: str = "") -> None:
        """에러 로깅."""
        if self._closed or not self._response_file:
            return

        self.stats.total_errors += 1

        timestamp = datetime.utcnow().isoformat()
        self._response_file.write(
            f"\n[{index}] {timestamp} ← {target_info} [ERROR: {error}]\n"
        )
        self._response_file.flush()

    def update_stats(self, stats_dict: Dict[str, Any]) -> None:
        """외부 통계로 세션 통계 업데이트."""
        if "total_sent" in stats_dict:
            self.stats.total_sent = stats_dict["total_sent"]
        if "total_responses" in stats_dict:
            self.stats.total_responses = stats_dict["total_responses"]
        if "total_timeouts" in stats_dict:
            self.stats.total_timeouts = stats_dict["total_timeouts"]
        if "total_errors" in stats_dict:
            self.stats.total_errors = stats_dict["total_errors"]
        if "response_codes" in stats_dict:
            self.stats.response_codes = stats_dict["response_codes"]
        if "avg_rtt_ms" in stats_dict:
            self.stats.avg_rtt_ms = stats_dict["avg_rtt_ms"]

    def save_metadata(self) -> Path:
        """세션 메타데이터를 JSON으로 저장."""
        metadata = {
            "session_id": self.session_dir.name,
            "scenario_name": self.name,
            "config_files": self.config_files,
            "start_time": self.start_time.isoformat() + "Z",
            "end_time": (self.end_time.isoformat() + "Z") if self.end_time else None,
            "mode": self.mode,
            "target": self.target,
            "monitors": self.monitors,
            "stats": self.stats.to_dict(),
        }

        metadata_file = self.session_dir / "session.json"
        with open(metadata_file, "w", encoding="utf-8") as f:
            json.dump(metadata, f, indent=2, ensure_ascii=False)

        return metadata_file

    def close(self) -> None:
        """세션 종료 및 리소스 정리."""
        if self._closed:
            return

        self._closed = True
        self.end_time = datetime.utcnow()

        # 파일 핸들 닫기
        if self._sent_file:
            self._sent_file.close()
            self._sent_file = None

        if self._response_file:
            self._response_file.close()
            self._response_file = None

        # 로그 핸들러 제거
        if self._log_handler:
            logging.getLogger().removeHandler(self._log_handler)
            self._log_handler.close()
            self._log_handler = None

        # 메타데이터 저장
        self.save_metadata()

        logging.info("Session closed: %s", self.session_dir)

    def __enter__(self) -> "FuzzSession":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    # 편의 프로퍼티들
    @property
    def sent_packets_file(self) -> Path:
        return self.session_dir / "sent_packets.log"

    @property
    def responses_file(self) -> Path:
        return self.session_dir / "responses.log"

    @property
    def log_file(self) -> Path:
        return self.session_dir / "fuzz.log"

    @property
    def pcap_file(self) -> Path:
        return self.session_dir / "capture.pcap"

    @property
    def adb_file(self) -> Path:
        return self.session_dir / "adb.log"

    @property
    def crashes_dir(self) -> Path:
        return self.session_dir / "crashes"
