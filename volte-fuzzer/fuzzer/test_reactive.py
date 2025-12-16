#!/usr/bin/env python3
"""
Reactive 모드 테스트 스크립트

사용법:
    python test_reactive.py
"""

import json
import sys
import logging
from pathlib import Path

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# Add fuzzer to path
sys.path.insert(0, str(Path(__file__).parent))

from fuzzer.runner import ScenarioRunner

def main():
    """Reactive 시나리오 실행."""

    # 시나리오 로드
    scenario_path = Path(__file__).parent / "scenarios" / "stateful" / "reactive_authinfo_overflow.json"

    if not scenario_path.exists():
        logger.error(f"Scenario file not found: {scenario_path}")
        return 1

    logger.info(f"Loading scenario: {scenario_path}")

    try:
        with open(scenario_path, 'r', encoding='utf-8') as f:
            config = json.load(f)
    except Exception as e:
        logger.error(f"Failed to load scenario: {e}")
        return 1

    # ScenarioRunner 생성
    try:
        runner = ScenarioRunner(
            config=config,
            ue_ip="172.22.0.21",  # P-CSCF 주소
            ue_port=5060,
            with_adb=False,  # ADB 모니터링 비활성화
            with_sniffer=False,  # Sniffer 비활성화
        )
    except Exception as e:
        logger.error(f"Failed to create ScenarioRunner: {e}")
        return 1

    # 시나리오 실행
    logger.info("=" * 80)
    logger.info("🎬 Starting Reactive Scenario")
    logger.info("=" * 80)

    try:
        result = runner.execute()

        logger.info("=" * 80)
        logger.info("📊 Scenario Result")
        logger.info("=" * 80)
        logger.info(f"Status: {result.get('status')}")
        logger.info(f"Transitions Triggered: {result.get('transitions_triggered')}")
        logger.info(f"States Visited: {result.get('states_visited')}")
        logger.info(f"Metrics: {result.get('metrics')}")
        logger.info(f"Errors: {result.get('errors')}")

        return 0 if result.get('status') == 'success' else 1

    except KeyboardInterrupt:
        logger.info("⚠️  Interrupted by user")
        return 1
    except Exception as e:
        logger.error(f"Scenario execution failed: {e}", exc_info=True)
        return 1
    finally:
        try:
            runner.cleanup()
        except Exception as e:
            logger.warning(f"Cleanup failed: {e}")

if __name__ == "__main__":
    sys.exit(main())
