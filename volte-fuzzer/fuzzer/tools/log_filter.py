"""
키워드 기반 로그 필터.

사용 예:
    from tools.log_filter import filter_log
    filter_log("logs/adb/sample.log", "ERROR")
"""

import sys


def filter_log(file_path: str, keyword: str, ignore_case: bool = True) -> None:
    """
    해당 파일에서 키워드를 포함한 모든 줄을 출력.

    Args:
        file_path: 로그 파일 경로.
        keyword: 찾을 문자열.
        ignore_case: 대소문자 무시 여부.
    """
    if not keyword:
        return

    kw = keyword.lower() if ignore_case else keyword
    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as handle:
            for line in handle:
                haystack = line.lower() if ignore_case else line
                if kw in haystack:
                    sys.stdout.write(line)
    except FileNotFoundError:
        sys.stderr.write(f"Log file not found: {file_path}\n")
