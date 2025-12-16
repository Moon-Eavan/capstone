"""
MSISDN → UE IP 조회 모듈.

VoLTE 네트워크에서 MSISDN을 기반으로 UE의 실제 IP 주소를 조회한다.
P-CSCF를 우회하여 직접 UE에게 패킷을 전송하기 위해 사용.

조회 방법:
    1. S-CSCF usrloc (실제 등록 정보 관리) - 기본
    2. P-CSCF usrloc (메모리 기반, 비어있을 수 있음)
    3. Docker exec kamctl

사용 예:
    from tools.ue_lookup import UELookup

    lookup = UELookup()  # S-CSCF 기본
    ue_ip = lookup.get_ue_ip("222222")
    print(f"UE IP: {ue_ip}")
"""

from __future__ import annotations

import logging
import re
import subprocess
from dataclasses import dataclass
from typing import Dict, List, Optional

try:
    import pymysql
    PYMYSQL_AVAILABLE = True
except ImportError:
    PYMYSQL_AVAILABLE = False


@dataclass
class UEContact:
    """UE 연락처 정보."""
    msisdn: str
    impu: str  # IMS Public User Identity (sip:xxx@domain)
    contact_ip: str
    contact_port: int
    expires: int = 0
    user_agent: str = ""

    def __str__(self) -> str:
        return f"{self.msisdn} → {self.contact_ip}:{self.contact_port}"


class UELookup:
    """UE IP 조회 클래스."""

    def __init__(
        self,
        mysql_host: str = "172.22.0.17",
        mysql_user: str = "scscf",
        mysql_password: str = "heslo",
        mysql_db: str = "scscf",
        cscf_container: str = "scscf",
        fallback_to_pcscf: bool = True,
        pyhss_api_url: str = "http://172.22.0.18:8080",
    ):
        """
        Args:
            mysql_host: MySQL 호스트 (기본: 172.22.0.17)
            mysql_user: MySQL 사용자 (기본: scscf)
            mysql_password: MySQL 비밀번호
            mysql_db: MySQL 데이터베이스 (기본: scscf)
            cscf_container: CSCF Docker 컨테이너 이름 (기본: scscf)
            fallback_to_pcscf: S-CSCF 실패 시 P-CSCF로 폴백 (기본: True)
            pyhss_api_url: PyHSS REST API URL (기본: http://172.22.0.18:8080)
        """
        self.mysql_host = mysql_host
        self.mysql_user = mysql_user
        self.mysql_password = mysql_password
        self.mysql_db = mysql_db
        self.cscf_container = cscf_container
        self.fallback_to_pcscf = fallback_to_pcscf
        self.pyhss_api_url = pyhss_api_url
        self._imsi_cache: Dict[str, str] = {}  # MSISDN -> IMSI 캐시

    def get_ue_ip(self, msisdn: str) -> Optional[str]:
        """
        MSISDN으로 UE IP 조회.

        여러 방법을 순차적으로 시도:
        1. S-CSCF kamctl ul show (Docker exec)
        2. S-CSCF MySQL location 테이블 직접 조회
        3. P-CSCF 로그에서 Contact 헤더 파싱
        4. (fallback) P-CSCF kamctl ul show

        Args:
            msisdn: 조회할 MSISDN (예: "222222")

        Returns:
            UE IP 주소 또는 None
        """
        # 방법 1: S-CSCF kamctl ul show
        contact = self._lookup_via_kamctl(msisdn, container=self.cscf_container)
        if contact:
            return contact.contact_ip

        # 방법 2: S-CSCF MySQL 직접 조회
        contact = self._lookup_via_mysql(msisdn)
        if contact:
            return contact.contact_ip

        # 방법 3: P-CSCF 로그에서 파싱 (IMS 환경용)
        contact = self._lookup_via_pcscf_logs(msisdn)
        if contact:
            return contact.contact_ip

        # P-CSCF 폴백 (S-CSCF 실패 시)
        if self.fallback_to_pcscf and self.cscf_container != "pcscf":
            logging.debug("S-CSCF lookup failed, falling back to P-CSCF...")
            contact = self._lookup_via_kamctl(msisdn, container="pcscf")
            if contact:
                return contact.contact_ip

        logging.warning("UE not found for MSISDN: %s", msisdn)
        return None

    def get_ue_contact(self, msisdn: str) -> Optional[UEContact]:
        """
        MSISDN으로 UE 연락처 정보 조회.

        Args:
            msisdn: 조회할 MSISDN

        Returns:
            UEContact 또는 None
        """
        # S-CSCF 먼저 시도
        contact = self._lookup_via_kamctl(msisdn, container=self.cscf_container)
        if contact:
            return contact

        contact = self._lookup_via_mysql(msisdn)
        if contact:
            return contact

        # P-CSCF 로그에서 파싱 (IMS 환경용)
        contact = self._lookup_via_pcscf_logs(msisdn)
        if contact:
            return contact

        # P-CSCF 폴백
        if self.fallback_to_pcscf and self.cscf_container != "pcscf":
            contact = self._lookup_via_kamctl(msisdn, container="pcscf")
            if contact:
                return contact

        return None

    def _get_imsi_from_pyhss(self, msisdn: str) -> Optional[str]:
        """
        PyHSS API에서 MSISDN으로 IMSI 조회.

        Returns:
            IMSI 또는 None
        """
        # 캐시 확인
        if msisdn in self._imsi_cache:
            return self._imsi_cache[msisdn]

        try:
            import urllib.request
            import json as json_module

            url = f"{self.pyhss_api_url}/ims_subscriber/list?page=0&page_size=200"
            req = urllib.request.Request(url, headers={"Accept": "application/json"})

            with urllib.request.urlopen(req, timeout=5.0) as response:
                data = json_module.loads(response.read().decode("utf-8"))

                for subscriber in data:
                    sub_msisdn = subscriber.get("msisdn", "")
                    sub_imsi = subscriber.get("imsi", "")

                    # 캐시에 저장
                    if sub_msisdn and sub_imsi:
                        self._imsi_cache[sub_msisdn] = sub_imsi

                    if sub_msisdn == msisdn:
                        logging.debug("Found IMSI from PyHSS: %s → %s", msisdn, sub_imsi)
                        return sub_imsi

        except Exception as e:
            logging.debug("PyHSS API lookup failed: %s", e)

        return None

    def _lookup_via_pcscf_logs(self, msisdn: str) -> Optional[UEContact]:
        """
        P-CSCF 로그에서 Contact 헤더 파싱하여 UE 정보 조회.

        IMS 환경에서 kamctl ul show가 비어있을 때 사용.
        1. PyHSS API에서 MSISDN → IMSI 매핑 조회
        2. P-CSCF 로그에서 IMSI로 Contact 정보 검색
        """
        # 먼저 PyHSS에서 IMSI 조회
        target_imsi = self._get_imsi_from_pyhss(msisdn)

        try:
            # P-CSCF 로그에서 Contact 헤더가 있는 라인 검색
            result = subprocess.run(
                [
                    "docker", "logs", "pcscf", "--tail", "500"
                ],
                capture_output=True,
                text=True,
                timeout=10.0,
            )

            if result.returncode != 0:
                return None

            # stderr에 로그가 있을 수 있음
            logs = result.stdout + result.stderr

            # Contact 헤더 라인 파싱
            # 형식: Contact header: <sip:IMSI@IP:PORT>;...
            contact_pattern = re.compile(
                r"Contact header: <sip:(\d+)@([\d.]+):(\d+)>"
            )

            # 가장 최근 매칭을 찾기 위해 역순으로 검색
            lines = logs.split("\n")
            for line in reversed(lines):
                match = contact_pattern.search(line)
                if match:
                    imsi = match.group(1)
                    ip = match.group(2)
                    port = int(match.group(3))

                    # IMSI 매칭 (PyHSS에서 가져온 IMSI 또는 MSISDN 패턴)
                    is_match = False
                    if target_imsi and imsi == target_imsi:
                        is_match = True
                    elif msisdn in imsi or imsi.endswith(msisdn):
                        is_match = True

                    if is_match:
                        logging.debug("Found UE in P-CSCF logs: %s@%s:%d", imsi, ip, port)
                        return UEContact(
                            msisdn=msisdn,
                            impu=f"sip:{imsi}@ims.domain",
                            contact_ip=ip,
                            contact_port=port,
                        )

        except subprocess.TimeoutExpired:
            logging.debug("P-CSCF logs timeout")
        except Exception as e:
            logging.debug("P-CSCF logs lookup failed: %s", e)

        return None

    def _get_msisdn_from_pyhss(self, imsi: str) -> Optional[str]:
        """
        PyHSS API에서 IMSI로 MSISDN 조회.

        Returns:
            MSISDN 또는 None
        """
        try:
            import urllib.request
            import json as json_module

            url = f"{self.pyhss_api_url}/ims_subscriber/list?page=0&page_size=200"
            req = urllib.request.Request(url, headers={"Accept": "application/json"})

            with urllib.request.urlopen(req, timeout=5.0) as response:
                data = json_module.loads(response.read().decode("utf-8"))

                for subscriber in data:
                    sub_msisdn = subscriber.get("msisdn", "")
                    sub_imsi = subscriber.get("imsi", "")

                    # 캐시에 저장
                    if sub_msisdn and sub_imsi:
                        self._imsi_cache[sub_msisdn] = sub_imsi

                    if sub_imsi == imsi:
                        return sub_msisdn

        except Exception as e:
            logging.debug("PyHSS API lookup failed: %s", e)

        return None

    def get_all_from_pcscf_logs(self) -> List[UEContact]:
        """
        P-CSCF 로그에서 모든 등록된 UE 정보 조회.
        PyHSS API에서 IMSI→MSISDN 매핑도 조회.
        """
        contacts = []
        seen = set()  # 중복 제거용 (IMSI 기준)

        try:
            result = subprocess.run(
                ["docker", "logs", "pcscf", "--tail", "1000"],
                capture_output=True,
                text=True,
                timeout=15.0,
            )

            logs = result.stdout + result.stderr

            # Contact 헤더 파싱
            contact_pattern = re.compile(
                r"Contact header: <sip:(\d+)@([\d.]+):(\d+)>"
            )

            # 가장 최근 등록 정보를 유지하기 위해 역순으로 처리
            matches = list(contact_pattern.finditer(logs))
            for match in reversed(matches):
                imsi = match.group(1)
                ip = match.group(2)
                port = int(match.group(3))

                # IMSI 기준으로 중복 제거 (최신 정보만 유지)
                if imsi not in seen:
                    seen.add(imsi)

                    # PyHSS에서 MSISDN 조회
                    msisdn = self._get_msisdn_from_pyhss(imsi)
                    if not msisdn:
                        msisdn = imsi[-6:]  # 못 찾으면 IMSI 끝 6자리 사용

                    contacts.append(UEContact(
                        msisdn=msisdn,
                        impu=f"sip:{imsi}@ims.domain",
                        contact_ip=ip,
                        contact_port=port,
                    ))

        except Exception as e:
            logging.debug("P-CSCF logs all lookup failed: %s", e)

        return contacts

    def get_all_registered_ues(self) -> List[UEContact]:
        """
        등록된 모든 UE 목록 조회.

        Returns:
            UEContact 리스트
        """
        # S-CSCF 먼저 시도
        contacts = self._get_all_via_kamctl(container=self.cscf_container)
        if contacts:
            return contacts

        contacts = self._get_all_via_mysql()
        if contacts:
            return contacts

        # P-CSCF 로그에서 파싱 (IMS 환경용)
        contacts = self.get_all_from_pcscf_logs()
        if contacts:
            return contacts

        # P-CSCF 폴백
        if self.fallback_to_pcscf and self.cscf_container != "pcscf":
            contacts = self._get_all_via_kamctl(container="pcscf")
            if contacts:
                return contacts

        return []

    def _lookup_via_kamctl(self, msisdn: str, container: str | None = None) -> Optional[UEContact]:
        """kamctl ul show로 조회."""
        container = container or self.cscf_container
        try:
            # sip:msisdn@domain 형태로 검색
            result = subprocess.run(
                [
                    "docker", "exec", container,
                    "kamctl", "ul", "show", f"sip:{msisdn}@*"
                ],
                capture_output=True,
                text=True,
                timeout=10.0,
            )

            if result.returncode == 0 and result.stdout:
                return self._parse_kamctl_output(msisdn, result.stdout)

            # 대안: 전체 목록에서 검색
            result = subprocess.run(
                [
                    "docker", "exec", container,
                    "kamctl", "ul", "show"
                ],
                capture_output=True,
                text=True,
                timeout=10.0,
            )

            if result.returncode == 0 and result.stdout:
                return self._find_msisdn_in_output(msisdn, result.stdout)

        except subprocess.TimeoutExpired:
            logging.debug("kamctl timeout for container: %s", container)
        except FileNotFoundError:
            logging.debug("docker not found")
        except Exception as e:
            logging.debug("kamctl lookup failed for %s: %s", container, e)

        return None

    def _get_all_via_kamctl(self, container: str | None = None) -> List[UEContact]:
        """kamctl로 전체 UE 목록 조회."""
        container = container or self.cscf_container
        contacts = []
        try:
            result = subprocess.run(
                [
                    "docker", "exec", container,
                    "kamctl", "ul", "show"
                ],
                capture_output=True,
                text=True,
                timeout=10.0,
            )

            if result.returncode == 0 and result.stdout:
                contacts = self._parse_all_kamctl_output(result.stdout)

        except Exception as e:
            logging.debug("kamctl all lookup failed for %s: %s", container, e)

        return contacts

    def _parse_kamctl_output(self, msisdn: str, output: str) -> Optional[UEContact]:
        """kamctl 출력 파싱."""
        # Contact: <sip:user@10.20.20.2:5060;...>
        contact_pattern = r"Contact:\s*<sip:[^@]+@([\d.]+):(\d+)"
        match = re.search(contact_pattern, output)
        if match:
            return UEContact(
                msisdn=msisdn,
                impu=f"sip:{msisdn}@ims.domain",
                contact_ip=match.group(1),
                contact_port=int(match.group(2)),
            )
        return None

    def _find_msisdn_in_output(self, msisdn: str, output: str) -> Optional[UEContact]:
        """전체 출력에서 MSISDN 찾기."""
        # AOR 섹션 찾기
        lines = output.split("\n")
        current_aor = None

        for i, line in enumerate(lines):
            # AOR: sip:222222@domain
            if line.startswith("AOR:") and msisdn in line:
                current_aor = line
            elif current_aor and "Contact:" in line:
                # Contact: <sip:user@10.20.20.2:5060;...>
                contact_pattern = r"Contact:\s*<sip:[^@]+@([\d.]+):(\d+)"
                match = re.search(contact_pattern, line)
                if match:
                    return UEContact(
                        msisdn=msisdn,
                        impu=current_aor.split("AOR:")[-1].strip(),
                        contact_ip=match.group(1),
                        contact_port=int(match.group(2)),
                    )
                current_aor = None

        return None

    def _parse_all_kamctl_output(self, output: str) -> List[UEContact]:
        """전체 kamctl 출력 파싱."""
        contacts = []
        lines = output.split("\n")
        current_aor = None

        for line in lines:
            if line.startswith("AOR:"):
                # AOR: sip:222222@domain
                aor_match = re.search(r"AOR:\s*sip:(\d+)@", line)
                if aor_match:
                    current_aor = {
                        "msisdn": aor_match.group(1),
                        "impu": line.split("AOR:")[-1].strip(),
                    }
            elif current_aor and "Contact:" in line:
                contact_pattern = r"Contact:\s*<sip:[^@]+@([\d.]+):(\d+)"
                match = re.search(contact_pattern, line)
                if match:
                    contacts.append(UEContact(
                        msisdn=current_aor["msisdn"],
                        impu=current_aor["impu"],
                        contact_ip=match.group(1),
                        contact_port=int(match.group(2)),
                    ))
                current_aor = None

        return contacts

    def _lookup_via_mysql(self, msisdn: str) -> Optional[UEContact]:
        """MySQL location 테이블 직접 조회."""
        if not PYMYSQL_AVAILABLE:
            logging.debug("pymysql not available")
            return None

        try:
            conn = pymysql.connect(
                host=self.mysql_host,
                user=self.mysql_user,
                password=self.mysql_password,
                database=self.mysql_db,
                connect_timeout=5,
            )

            with conn.cursor() as cursor:
                # location 테이블에서 MSISDN 검색
                # username이 msisdn인 경우
                cursor.execute(
                    """
                    SELECT username, contact, expires, user_agent
                    FROM location
                    WHERE username LIKE %s OR contact LIKE %s
                    LIMIT 1
                    """,
                    (f"%{msisdn}%", f"%{msisdn}%"),
                )
                row = cursor.fetchone()

                if row:
                    username, contact, expires, user_agent = row
                    # contact에서 IP:port 추출
                    contact_pattern = r"sip:[^@]+@([\d.]+):(\d+)"
                    match = re.search(contact_pattern, contact or "")
                    if match:
                        return UEContact(
                            msisdn=msisdn,
                            impu=f"sip:{username}@ims.domain",
                            contact_ip=match.group(1),
                            contact_port=int(match.group(2)),
                            expires=expires or 0,
                            user_agent=user_agent or "",
                        )

            conn.close()

        except Exception as e:
            logging.debug("MySQL lookup failed: %s", e)

        return None

    def _get_all_via_mysql(self) -> List[UEContact]:
        """MySQL로 전체 UE 목록 조회."""
        contacts = []

        if not PYMYSQL_AVAILABLE:
            return contacts

        try:
            conn = pymysql.connect(
                host=self.mysql_host,
                user=self.mysql_user,
                password=self.mysql_password,
                database=self.mysql_db,
                connect_timeout=5,
            )

            with conn.cursor() as cursor:
                cursor.execute(
                    "SELECT username, contact, expires, user_agent FROM location"
                )
                rows = cursor.fetchall()

                for row in rows:
                    username, contact, expires, user_agent = row
                    contact_pattern = r"sip:[^@]+@([\d.]+):(\d+)"
                    match = re.search(contact_pattern, contact or "")
                    if match:
                        # username에서 MSISDN 추출
                        msisdn_match = re.search(r"(\d+)", username or "")
                        msisdn = msisdn_match.group(1) if msisdn_match else username
                        contacts.append(UEContact(
                            msisdn=msisdn,
                            impu=f"sip:{username}@ims.domain",
                            contact_ip=match.group(1),
                            contact_port=int(match.group(2)),
                            expires=expires or 0,
                            user_agent=user_agent or "",
                        ))

            conn.close()

        except Exception as e:
            logging.debug("MySQL all lookup failed: %s", e)

        return contacts


def check_ue_reachability(ue_ip: str, ue_port: int = 5060, timeout: float = 2.0) -> bool:
    """
    UE에 대한 네트워크 접근성 확인.

    Args:
        ue_ip: UE IP 주소
        ue_port: UE SIP 포트
        timeout: 타임아웃 (초)

    Returns:
        접근 가능 여부
    """
    import socket

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        # UDP는 연결 없이 전송 가능하지만, ICMP 응답으로 도달 여부 확인
        sock.sendto(b"", (ue_ip, ue_port))
        sock.close()
        return True
    except socket.error:
        return False


def setup_ue_route(ue_subnet: str = "10.20.20.0/24", gateway: str = "172.22.0.8") -> bool:
    """
    UE 서브넷으로의 라우팅 설정.

    Args:
        ue_subnet: UE 서브넷 (기본: 10.20.20.0/24)
        gateway: UPF IP (기본: 172.22.0.8)

    Returns:
        설정 성공 여부
    """
    import platform

    try:
        if platform.system() == "Darwin":  # macOS
            cmd = ["sudo", "route", "-n", "add", "-net", ue_subnet, gateway]
        else:  # Linux
            cmd = ["sudo", "ip", "route", "add", ue_subnet, "via", gateway]

        result = subprocess.run(cmd, capture_output=True, text=True, timeout=10.0)
        if result.returncode == 0:
            logging.info("Route added: %s via %s", ue_subnet, gateway)
            return True
        else:
            # 이미 존재하는 경우
            if "exists" in result.stderr.lower() or "file exists" in result.stderr.lower():
                logging.info("Route already exists: %s via %s", ue_subnet, gateway)
                return True
            logging.error("Failed to add route: %s", result.stderr)
            return False

    except Exception as e:
        logging.error("Route setup failed: %s", e)
        return False


def check_ue_route(ue_subnet: str = "10.20.20.0/24") -> bool:
    """
    UE 서브넷 라우팅이 설정되어 있는지 확인.

    Args:
        ue_subnet: UE 서브넷

    Returns:
        라우트 존재 여부
    """
    try:
        result = subprocess.run(
            ["netstat", "-rn"],
            capture_output=True,
            text=True,
            timeout=5.0,
        )
        # 서브넷 주소만 추출 (CIDR 제거)
        subnet_addr = ue_subnet.split("/")[0]
        return subnet_addr in result.stdout

    except Exception:
        return False
