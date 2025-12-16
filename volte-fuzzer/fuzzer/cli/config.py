"""
설정 로딩 및 환경 변수 처리.

시나리오 JSON 파일 로딩, .env 파일에서 P-CSCF 기본값 읽기,
CLI 옵션 오버라이드 적용 등을 담당.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

ENV_PATH = Path(__file__).resolve().parent.parent.parent / ".env"
LOG_DIR = Path("logs/sip")


def load_pcscf_defaults() -> tuple[str, int]:
    """
    .env 파일에서 P-CSCF 호스트/포트 읽기.

    Returns:
        (host, port) 튜플. 파일이 없거나 값이 없으면 기본값 반환.
    """
    host, port = "10.4.128.21", 5060

    try:
        with ENV_PATH.open() as env_file:
            for line in env_file:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue

                key, value = line.split("=", 1)
                key, value = key.strip(), value.strip().strip("\"'")

                if key == "PCSCF_IP" and value:
                    host = value
                elif key == "PCSCF_BIND_PORT":
                    try:
                        port = int(value)
                    except ValueError:
                        pass
    except FileNotFoundError:
        pass

    return host, port


def apply_defaults(
    cfg: dict,
    ue_ip: Optional[str] = None,
    ue_port: Optional[int] = None,
) -> dict:
    """
    단일 시나리오에 환경 기본값과 CLI 오버라이드 적용.

    Args:
        cfg: 시나리오 설정 딕셔너리
        ue_ip: CLI에서 지정한 대상 IP (옵션)
        ue_port: CLI에서 지정한 대상 포트 (옵션)

    Returns:
        기본값이 적용된 설정 딕셔너리
    """
    cfg = dict(cfg or {})

    env_host, env_port = load_pcscf_defaults()
    cfg.setdefault("dst_ip", env_host)
    cfg.setdefault("dst_port", env_port)

    if ue_ip:
        cfg["dst_ip"] = ue_ip
    if ue_port is not None:
        cfg["dst_port"] = ue_port

    cfg.setdefault("transport", cfg.get("transport", "UDP"))
    cfg.setdefault("delay_ms", cfg.get("delay_ms", 0))

    return cfg


def load_configs(
    cfg_path: Path,
    ue_ip: Optional[str] = None,
    ue_port: Optional[int] = None,
) -> list[dict]:
    """
    JSON 파일에서 하나 이상의 시나리오 설정 로드.

    지원 형식:
    - 단일 시나리오: {...}
    - 시퀀스: {"defaults": {...}, "sequence": [{...}, {...}]}
    - 배열: [{...}, {...}]

    Args:
        cfg_path: JSON 파일 경로
        ue_ip: CLI에서 지정한 대상 IP (옵션)
        ue_port: CLI에서 지정한 대상 포트 (옵션)

    Returns:
        시나리오 설정 딕셔너리 리스트

    Raises:
        ValueError: 시퀀스가 비어있는 경우
    """
    with cfg_path.open() as handle:
        raw = json.load(handle)

    # {"sequence": [...]} 또는 루트 배열 지원
    if isinstance(raw, dict) and "sequence" in raw:
        defaults = raw.get("defaults", {}) or {}
        sequence = raw.get("sequence") or []
    elif isinstance(raw, list):
        defaults = {}
        sequence = raw
    else:
        return [apply_defaults(raw, ue_ip=ue_ip, ue_port=ue_port)]

    configs: list[dict] = []
    for item in sequence:
        scenario = {}
        scenario.update(defaults)
        scenario.update(item or {})
        configs.append(apply_defaults(scenario, ue_ip=ue_ip, ue_port=ue_port))

    if not configs:
        raise ValueError(f"No scenarios found in sequence for {cfg_path}")

    return configs


def is_stateful_scenario(config: dict) -> bool:
    """
    JSON config가 stateful 모드인지 확인.

    Returns:
        mode="stateful"이 명시된 경우 True, 그 외 False
    """
    return config.get("mode") == "stateful"


def has_sniffer_enabled(config: dict) -> bool:
    """
    스니퍼 활성화 여부 확인.

    Args:
        config: 시나리오 설정 딕셔너리

    Returns:
        sniffer.enabled가 True인 경우 True
    """
    sniffer = config.get("sniffer", {})
    return sniffer.get("enabled", False)


def load_stateful_config(cfg_path: Path) -> dict:
    """
    Stateful 시나리오 JSON 로드 (원본 구조 유지).

    Args:
        cfg_path: JSON 파일 경로

    Returns:
        원본 JSON 딕셔너리
    """
    with cfg_path.open() as handle:
        return json.load(handle)
