"""
CLI 모듈 패키지.

구성:
- config: 설정 로딩 및 환경 변수 처리
- monitoring: ADB, Crash, Pcap 모니터링
- fuzz: 퍼징 실행 로직
- preview: 미리보기 기능
- utils: 유틸리티 함수
"""

from .config import (
    ENV_PATH,
    LOG_DIR,
    load_pcscf_defaults,
    load_configs,
    apply_defaults,
    is_stateful_scenario,
    load_stateful_config,
)

from .monitoring import (
    setup_logging,
    start_recorder,
    start_crash_monitor,
    stop_crash_monitor,
    start_pcap_capture,
    stop_pcap_capture,
)

from .utils import (
    strip_header,
    print_packet_hex,
    print_response_details,
    validate_stateful_scenario,
)

from .preview import (
    preview_messages,
    preview_parallel,
    preview_stateful_scenario,
    run_preview_unified,
)

from .fuzz import (
    run_fuzz_unified,
    run_single_mode,
    run_dumpipe_single,
    run_sequential_mode,
    run_parallel_mode,
    run_stateful_mode,
)

__all__ = [
    # config
    "ENV_PATH",
    "LOG_DIR",
    "load_pcscf_defaults",
    "load_configs",
    "apply_defaults",
    "is_stateful_scenario",
    "load_stateful_config",
    # monitoring
    "setup_logging",
    "start_recorder",
    "start_crash_monitor",
    "stop_crash_monitor",
    "start_pcap_capture",
    "stop_pcap_capture",
    # utils
    "strip_header",
    "print_packet_hex",
    "print_response_details",
    "validate_stateful_scenario",
    # preview
    "preview_messages",
    "preview_parallel",
    "preview_stateful_scenario",
    "run_preview_unified",
    # fuzz
    "run_fuzz_unified",
    "run_single_mode",
    "run_dumpipe_single",
    "run_sequential_mode",
    "run_parallel_mode",
    "run_stateful_mode",
]
