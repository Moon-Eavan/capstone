"""
SIP 퍼징용 메시지 생성 및 송신 유틸리티.

주요 컴포넌트:
- generator: SIP 메시지 생성
- sender: P-CSCF 경유 송신
- dumpipe: P-CSCF 우회 직접 송신
- runner: 통합 Stateful 시나리오 실행 (응답 기반 + 스니핑 기반)
"""

# monitor 패키지를 찾을 수 있도록 프로젝트 루트를 sys.path에 추가
import sys
from pathlib import Path
_project_root = Path(__file__).parent.parent
if str(_project_root) not in sys.path:
    sys.path.insert(0, str(_project_root))

from fuzzer.generator import generate_messages
from fuzzer.sender import send_messages, send_messages_with_response
from fuzzer.dumpipe import DumpipeSender, DumpipeResult
from fuzzer.runner import ScenarioRunner

__all__ = [
    "generate_messages",
    "send_messages",
    "send_messages_with_response",
    "DumpipeSender",
    "DumpipeResult",
    "ScenarioRunner",
]
