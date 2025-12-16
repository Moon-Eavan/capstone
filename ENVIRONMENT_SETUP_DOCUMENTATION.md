# VoLTE 퍼징 환경 구축 상세 문서

## 개요 (Overview)

이 문서는 VoLTE(Voice over LTE) 퍼징을 위한 멀티호스트 테스트베드 환경 구성을 상세히 설명합니다.
두 대의 물리 컴퓨터를 사용하여 4G EPC 코어 네트워크, IMS 네트워크, 그리고 eNodeB/UE를 구축하였습니다.

**환경 구축 일자**: 2024년 10월
**구축자**: 캡스톤 프로젝트 팀
**네트워크 구성**: ipTIME 공유기 기반 사설망 (192.168.0.0/24)

---

## 시스템 아키텍처 (System Architecture)

### 호스트 구성 (Host Configuration)

```
┌─────────────────────────────────────────────────────────────────────┐
│                          전체 시스템 구성                              │
├─────────────────────────────────────────────────────────────────────┤
│                                                                       │
│  ┌──────────────────────────────────┐  ┌──────────────────────────┐ │
│  │  컴퓨터 1 (192.168.0.2)          │  │  컴퓨터 2 (192.168.0.5)  │ │
│  │  호스트명: capstone1             │  │  호스트명: capstone2     │ │
│  │  - srsRAN_4G eNodeB (네이티브)   │  │  - volte-fuzzer (Docker) │ │
│  │  - docker_open5gs (미사용)       │  │    * 전체 EPC + IMS      │ │
│  │  - SDR 하드웨어 연결             │  │    * 퍼징 환경           │ │
│  └──────────────────────────────────┘  └──────────────────────────┘ │
│           │ S1-MME (SCTP 36412)              │                       │
│           └──────────────────────────────────┘                       │
│                    물리 네트워크 연결                                  │
│              (ipTIME 공유기, 192.168.0.0/24)                         │
└─────────────────────────────────────────────────────────────────────┘
```

#### 컴퓨터 1 (192.168.0.2)
- **호스트명**: capstone1
- **역할**: eNodeB 호스팅 (SDR 하드웨어 연결)
- **운영체제**: Ubuntu Desktop 22.04 (듀얼부팅, 200GB 파티션)
- **SSH 접속**: `capstone@192.168.0.2` (비밀번호: capstone1234@)
- **프로젝트**:
  1. `srsRAN_4G`: Software Defined Radio 기반 eNodeB (네이티브 빌드) - **실제 사용**
  2. `docker_open5gs`: Open5GS 참조/백업용 (실행 안 함)
- **특이사항**:
  - SDR 하드웨어 USB 연결 필요
  - 물리 네트워크로 컴퓨터 2의 MME (192.168.0.5:36412)에 연결
  - docker_open5gs는 포트 충돌 문제로 실제 사용하지 않음

#### 컴퓨터 2 (192.168.0.5)
- **호스트명**: capstone2
- **역할**: EPC + IMS 네트워크 및 퍼징 타겟 호스팅 (**메인 시스템**)
- **운영체제**: Ubuntu 22.04 이상
- **SSH 접속**: `cjs@192.168.0.5` (비밀번호: cap1stone234@)
- **프로젝트**:
  - `volte-fuzzer`: VoLTE 퍼징 환경 (Docker Compose) - **실제 사용**
    - EPC 전체: HSS, MME, SGW-C/U, SMF, UPF, PCRF
    - IMS 전체: P/I/S-CSCF, PyHSS, RTPEngine, DNS
- **실행 방법**: `./build_project.sh` (자동 빌드 및 시작)
- **웹 인터페이스**:
  - WebUI: http://192.168.0.5:9999 (가입자 관리)
  - PyHSS API: http://192.168.0.5:8080
- **특이사항**:
  - MME 포트 36412를 호스트에 노출하여 외부 eNodeB(컴퓨터 1) 연결 수용
  - P-CSCF 포트 5060을 호스트에 노출하여 퍼징 접근 가능
  - 전체 EPC + IMS가 하나의 호스트에서 실행됨

---

## 네트워크 토폴로지 (Network Topology)

### 1. 물리 네트워크 (Physical Network)

```
192.168.0.0/24 (물리 네트워크 - ipTIME 공유기)
├── 192.168.0.1  → ipTIME 공유기 (게이트웨이)
├── 192.168.0.2  → 컴퓨터 1 (capstone1) - capstone@192.168.0.2
└── 192.168.0.5  → 컴퓨터 2 (capstone2) - cjs@192.168.0.5

외부 네트워크: 교수님 제공 고정 IP (라우터를 통해 인터넷 연결)
```

**네트워크 설정 이슈 (2024년 10월)**:
- 초기 설정 시 라우터까지는 연결(192.168.0.1 ping 성공)되나 외부 네트워크(8.8.8.8) 연결 실패
- 원인: ipTIME 공유기 설정 문제로 추정
- 해결: 공유기 비밀번호 확인 후 설정 조정으로 해결

### 2. Docker 가상 네트워크 (Docker Virtual Networks)

#### 컴퓨터 1 - docker_open5gs
```
네트워크명: docker_open5gs_default
서브넷: 172.22.0.0/24
브리지: br-open5gs (자동 생성)

주요 컴포넌트 IP:
├── 172.22.0.2   → MongoDB (가입자 DB)
├── 172.22.0.3   → HSS (Home Subscriber Server)
├── 172.22.0.4   → PCRF (Policy Control)
├── 172.22.0.5   → SGWC (Serving Gateway Control)
├── 172.22.0.6   → SGWU (Serving Gateway User)
├── 172.22.0.7   → SMF (Session Management)
└── 172.22.0.8   → UPF (User Plane Function)
```

#### 컴퓨터 2 - volte-fuzzer
```
네트워크명: docker_open5gs_default
서브넷: 172.22.0.0/24
브리지: br-volte (명시적 설정)

주요 컴포넌트 IP:
├── 172.22.0.2   → MongoDB
├── 172.22.0.9   → MME (Mobility Management Entity) ⭐
├── 172.22.0.5   → SGWC (Serving Gateway Control)
├── 172.22.0.6   → SGWU (Serving Gateway User)
├── 172.22.0.7   → SMF (Session Management)
├── 172.22.0.8   → UPF (User Plane Function)
├── 172.22.0.15  → DNS (IMS DNS 서버)
├── 172.22.0.16  → RTPEngine (미디어 프록시)
├── 172.22.0.17  → MySQL (IMS DB)
├── 172.22.0.18  → PyHSS (IMS HSS)
├── 172.22.0.19  → I-CSCF (Interrogating CSCF)
├── 172.22.0.20  → S-CSCF (Serving CSCF)
└── 172.22.0.21  → P-CSCF (Proxy CSCF) 🎯 퍼징 타겟
```

---

## 컴퓨터 1 상세 구성

### A. srsRAN_4G 프로젝트 (실제 사용)

#### 설치 방법
srsRAN 공식 문서 기반 설치:
1. 리포지토리 추가 및 설치:
```bash
sudo add-apt-repository ppa:srslte/releases
sudo apt-get update
sudo apt-get install srsenb
```

2. 또는 소스 빌드:
```bash
cd /home/capstone/srsRAN_4G
mkdir build && cd build
cmake ..
make -j$(nproc)
sudo make install
```

**참고 문서**:
- 설치: https://docs.srsran.com/projects/4g/en/latest/general/source/1_installation.html
- 실행: https://docs.srsran.com/projects/4g/en/latest/usermanuals/source/srsenb/source/2_enb_getstarted.html

#### SDR 하드웨어
- **장비**: USB 연결 SDR (USRP 또는 LimeSDR 등)
- **확인 명령어**:
  ```bash
  lsusb                    # USB 장치 확인
  uhd_find_devices         # UHD 기반 SDR 찾기
  ```
- **중요**: Docker 컨테이너에서는 SDR USB 인식 불가 → 네이티브 설치 필수

#### eNodeB 설정 (conf/enb.conf)

```ini
[enb]
enb_id = 0x19B            # eNodeB 식별자
mcc = 001                 # Mobile Country Code
mnc = 01                  # Mobile Network Code
mme_addr = 192.168.0.5    # MME 주소 (컴퓨터 2)
gtp_bind_addr = 127.0.1.1 # GTP 바인딩 주소
s1c_bind_addr = 127.0.1.1 # S1-C 바인딩 주소
s1c_bind_port = 0         # 동적 포트
n_prb = 50                # 물리 자원 블록 수

[enb_files]
sib_config = ../../../conf/sib.conf
rr_config  = ../../../conf/rr.conf
rb_config  = ../../../conf/rb.conf

[rf]
tx_gain = 80              # 송신 게인 (dB)
rx_gain = 40              # 수신 게인 (dB)
# device_name = auto      # SDR 하드웨어 자동 감지
```

#### eNodeB 동작 방식
1. **S1-MME 연결**: SCTP 프로토콜로 MME(192.168.0.5:36412, 컴퓨터 2)와 제어 평면 연결
2. **S1-U 연결**: GTP-U 프로토콜로 SGW-U(172.22.0.6, 컴퓨터 2 Docker 네트워크)와 데이터 평면 연결
3. **UE 연결**: LTE 무선 인터페이스로 UE와 통신

---

### B. docker_open5gs 프로젝트 (참조용, 미사용)

이 프로젝트는 컴퓨터 1에 설치되어 있지만 **실제로는 사용하지 않습니다**.

**사용하지 않는 이유**:
- srsRAN_4G eNodeB와 동시 실행 시 포트 충돌 발생
- MME와 eNodeB가 같은 호스트에 있을 경우 네트워크 설정 복잡
- 대신 컴퓨터 2의 volte-fuzzer를 메인으로 사용

**참고**: 원본 docker_open5gs 설정은 `/home/capstone/docker_open5gs`에 보관되어 있습니다.

---

## 컴퓨터 2 상세 구성

### volte-fuzzer 프로젝트

#### 배포 파일
- **Docker Compose**: `docker-compose.yml`
- **환경 변수**: `.env` (생성 필요, `.env.example` 참조)

#### 주요 환경 변수 (.env.example)
```bash
# 네트워크 설정
TEST_NETWORK=172.22.0.0/24
DOCKER_HOST_IP=192.168.0.5    # 컴퓨터 2의 물리 IP

# PLMN 정보
MCC=001
MNC=01

# 데이터베이스
MONGO_IP=172.22.0.2
MYSQL_IP=172.22.0.17

# EPC 컴포넌트 (⚠️ 모두 컴퓨터 2에서 실행됨)
HSS_IP=172.22.0.3              # (컴퓨터 1에서 실행)
MME_IP=172.22.0.9              # ⭐ 컴퓨터 2에서 실행
SGWC_IP=172.22.0.5
SGWU_IP=172.22.0.6
SMF_IP=172.22.0.7
UPF_IP=172.22.0.8
PCRF_IP=172.22.0.4             # (컴퓨터 1에서 실행)

# IMS 컴포넌트
DNS_IP=172.22.0.15
RTPENGINE_IP=172.22.0.16
PYHSS_IP=172.22.0.18
PYHSS_BIND_PORT=3875
ICSCF_IP=172.22.0.19
ICSCF_BIND_PORT=3869
SCSCF_IP=172.22.0.20
SCSCF_BIND_PORT=3870
PCSCF_IP=172.22.0.21          # ⭐ 퍼징 타겟
PCSCF_BIND_PORT=3871

# UE IP 대역
UE_IPV4_INTERNET=192.168.100.0/24
UE_IPV4_IMS=192.168.101.0/24

# 가입자 정보 예시
UE1_IMSI=001011234567895
UE1_KI=8baf473f2f8fd09487cccbd7097c6862
UE1_OP=11111111111111111111111111111111
UE1_AMF=8000
UE1_MSISDN=9012345678
```

#### 핵심 컴포넌트

##### 1. MongoDB (172.22.0.2)
- **역할**: Open5GS 가입자 DB 복제본
- **용도**: WebUI를 통한 가입자 관리
- **포트**: 27017/tcp

##### 2. MME - Mobility Management Entity (172.22.0.9) ⭐
- **역할**: 이동성 관리, 세션 관리, 보안
- **위치**: 컴퓨터 2 (volte-fuzzer)
- **프로토콜**: 
  - S1-MME: SCTP 36412 (eNodeB 연결)
  - S6a: Diameter 3868 (HSS 연결 - 컴퓨터 1)
  - S11: GTPv2-C (SGW-C 연결)
- **포트 매핑**: `36412:36412/sctp` (호스트 포트로 노출)
- **특이사항**: 
  - eNodeB(컴퓨터 1)가 물리 네트워크를 통해 접근
  - 36412 포트를 호스트에 매핑하여 외부에서 접근 가능

##### 3. SGW-C - Serving Gateway Control (172.22.0.5)
- **역할**: S1-U 및 S5/S8 제어 평면
- **포트**: 2123/udp (GTPv2-C), 8805/udp (PFCP)
- **연결**: MME, SMF

##### 4. SGW-U - Serving Gateway User (172.22.0.6)
- **역할**: 사용자 트래픽 전달
- **포트**: 2152/udp (GTP-U), 8805/udp (PFCP)

##### 5. SMF/PGW-C (172.22.0.7)
- **역할**: 세션 관리, PDN 연결 관리
- **환경 변수**: `DEPLOY_MODE=4G`
- **포트**: 2123/udp (GTPv2-C), 3868/tcp (Diameter Gx)

##### 6. UPF/PGW-U (172.22.0.8)
- **역할**: 사용자 평면 게이트웨이, 인터넷 연결
- **포트**: 2152/udp (GTP-U)
- **특권**: 
  - `CAP_NET_ADMIN` 필요
  - `net.ipv4.ip_forward=1` 설정
- **가상 인터페이스**:
  - `ogstun`: 192.168.100.0/24 (Internet APN)
  - `ogstun2`: 192.168.101.0/24 (IMS APN)

##### 7. WebUI (172.22.0.26)
- **역할**: 가입자 관리 웹 인터페이스
- **포트**: 9999/tcp (호스트 포트 매핑)
- **접근**: http://192.168.0.5:9999
- **기능**: IMSI, K, OPc, APN 설정 관리

##### 8. DNS (172.22.0.15)
- **역할**: IMS 도메인 네임 서버
- **이미지**: docker_dns (커스텀 빌드)
- **설정 파일**:
  - `epc_zone`: EPC 도메인 (epc.mnc001.mcc001.3gppnetwork.org)
  - `ims_zone`: IMS 도메인 (ims.mnc001.mcc001.3gppnetwork.org)
  - `pub_3gpp_zone`: 3GPP 퍼블릭 도메인
- **DNS 레코드 예시**:
  ```
  pcscf.ims.mnc001.mcc001.3gppnetwork.org → 172.22.0.21
  icscf.ims.mnc001.mcc001.3gppnetwork.org → 172.22.0.19
  scscf.ims.mnc001.mcc001.3gppnetwork.org → 172.22.0.20
  ```

##### 9. MySQL (172.22.0.17)
- **역할**: IMS 데이터베이스
- **데이터베이스**:
  - `pcscf`: P-CSCF 세션 정보
  - `icscf`: I-CSCF 라우팅 정보
  - `scscf`: S-CSCF 가입자 등록 정보
  - `pyhss`: IMS HSS 가입자 프로파일

##### 10. PyHSS (172.22.0.18)
- **역할**: IMS Home Subscriber Server
- **프로토콜**: Diameter Cx/Dx
- **포트**: 
  - 3875/tcp, 3875/sctp (Diameter)
  - 8080/tcp (REST API, 호스트 매핑)
- **저장 정보**: 
  - IMS 가입자 프로파일
  - S-CSCF 할당 정보
  - 인증 벡터

##### 11. RTPEngine (172.22.0.16)
- **역할**: RTP 미디어 프록시 및 트랜스코딩
- **프로토콜**: 
  - 2223/udp (제어 인터페이스, NG)
  - 49000-50000/udp (RTP 미디어 포트 범위)
- **특권**: `CAP_NET_ADMIN`
- **설정**:
  - `TABLE=0`: iptables 사용 안 함
  - `TOS=184`: DSCP EF (Expedited Forwarding)

##### 12. I-CSCF (172.22.0.19)
- **역할**: Interrogating CSCF, IMS 진입점
- **이미지**: docker_kamailio
- **프로토콜**: 
  - SIP (4060/udp, 4060/tcp)
  - Diameter Cx (3869/tcp, 3869/sctp)
- **기능**:
  - PyHSS에서 S-CSCF 정보 조회
  - SIP REGISTER/INVITE 라우팅

##### 13. S-CSCF (172.22.0.20)
- **역할**: Serving CSCF, 세션 제어
- **프로토콜**: 
  - SIP (6060/udp, 6060/tcp)
  - Diameter Cx (3870/tcp, 3870/sctp)
- **기능**:
  - 사용자 등록 처리
  - 세션 생성/종료
  - 애플리케이션 서버 연동

##### 14. P-CSCF (172.22.0.21) 🎯 **퍼징 타겟**
- **역할**: Proxy CSCF, UE와의 첫 접점
- **이미지**: docker_kamailio
- **프로토콜**: 
  - SIP (5060/udp, 5060/tcp, 호스트 매핑)
  - Diameter Rx (3871/tcp, 3871/sctp)
- **특권**: 
  - `CAP_NET_ADMIN`
  - `privileged: true`
- **환경 변수**:
  - `COMPONENT_NAME=pcscf`
  - `DEPLOY_MODE=4G`
- **특수 라우팅** (pcscf_init.sh):
  ```bash
  # UE IP 대역으로의 라우트 추가
  ip r add ${UE_IPV4_IMS} via ${UPF_IP}
  ip r add ${UE_IPV4_INTERNET} via ${UPF_IP}
  
  # 실제 명령 예시:
  ip route add 192.168.101.0/24 via 172.22.0.8
  ip route add 192.168.100.0/24 via 172.22.0.8
  ```
- **기능**:
  - SIP 메시지 프록시
  - RTPEngine과 연동하여 미디어 처리
  - IPsec 보안 협회 관리 (선택적)
  - QoS 정책 협상 (PCRF와 Diameter Rx)

#### IMS 호출 흐름

```
UE (192.168.101.x)
    ↓ SIP REGISTER/INVITE (5060/udp)
P-CSCF (172.22.0.21) ⭐ 퍼징 포인트
    ↓ SIP (4060/udp)            ↓ Diameter Rx
I-CSCF (172.22.0.19)        PCRF (172.22.0.4)
    ↓ Diameter Cx
PyHSS (172.22.0.18)
    ↓
MySQL (172.22.0.17)

통화 설정 시:
P-CSCF ↔ S-CSCF (172.22.0.20)
    ↓
RTPEngine (172.22.0.16)
    ↓
UE (RTP 미디어)
```

---

## 라우팅 및 네트워크 경로 (Routing)

### 1. Docker 브리지 네트워크

#### 컴퓨터 1
```bash
# 자동 생성되는 브리지
br-open5gs (172.22.0.0/24)
├── veth-xxx → mongo (172.22.0.2)
├── veth-xxx → hss (172.22.0.3)
├── veth-xxx → sgwu (172.22.0.6)
└── veth-xxx → upf (172.22.0.8)
```

#### 컴퓨터 2
```bash
# 명시적으로 설정된 브리지
br-volte (172.22.0.0/24)
├── veth-xxx → dns (172.22.0.15)
├── veth-xxx → rtpengine (172.22.0.16)
├── veth-xxx → pcscf (172.22.0.21)
└── veth-xxx → pyhss (172.22.0.18)
```

### 2. 컨테이너 간 통신

#### 같은 호스트 내
- Docker 브리지를 통한 직접 통신
- 예: HSS (172.22.0.3) ↔ MongoDB (172.22.0.2)

#### 다른 호스트 간
- 물리 네트워크를 통한 통신
- 예: eNodeB (192.168.0.2) ↔ MME (192.168.0.5)

### 3. UE 트래픽 라우팅

```
UE (192.168.101.5) - IMS 통화
    ↓ LTE 무선
eNodeB (192.168.0.2)
    ↓ S1-U (GTP-U)
SGW-U (172.22.0.6)
    ↓ S5-U (GTP-U)
UPF/PGW-U (172.22.0.8)
    ↓ SGi (ogstun2 인터페이스)
172.22.0.0/24 네트워크
    ↓ ip route (P-CSCF에 설정된 라우트)
P-CSCF (172.22.0.21)
```

**핵심 라우팅 설정**:
```bash
# P-CSCF 컨테이너 내부에서 실행
ip route add 192.168.101.0/24 via 172.22.0.8
# 의미: UE IMS 트래픽을 UPF로 전달
```

### 4. SIP 시그널링 경로

```
UE (192.168.101.5:random_port)
    ↓ UDP/5060
P-CSCF (172.22.0.21:5060)
    ↓ UDP/4060
I-CSCF (172.22.0.19:4060)
    ↓ UDP/6060
S-CSCF (172.22.0.20:6060)
```

### 5. RTP 미디어 경로

```
UE A (192.168.101.5:49152)
    ↓ RTP
RTPEngine (172.22.0.16:49xxx)
    ↓ RTP
UE B (192.168.101.6:49153)
```

---

## 프로토콜 스택 및 인터페이스

### 1. EPC 인터페이스

| 인터페이스 | 프로토콜 | 포트 | 연결 |
|---------|--------|-----|-----|
| S1-MME | SCTP | 36412 | eNodeB ↔ MME |
| S1-U | GTP-U | 2152 | eNodeB ↔ SGW-U |
| S6a | Diameter | 3868 | MME ↔ HSS |
| S11 | GTPv2-C | 2123 | MME ↔ SGW-C |
| S5/S8-C | GTPv2-C | 2123 | SGW-C ↔ PGW-C |
| S5/S8-U | GTP-U | 2152 | SGW-U ↔ PGW-U |
| Gx | Diameter | 3873 | PGW-C ↔ PCRF |
| SGi | IP | - | PGW-U ↔ Internet/IMS |
| N4 (PFCP) | PFCP | 8805 | SMF ↔ UPF |

### 2. IMS 인터페이스

| 인터페이스 | 프로토콜 | 포트 | 연결 |
|---------|--------|-----|-----|
| Gm | SIP | 5060 | UE ↔ P-CSCF |
| Mw | SIP | 4060, 6060 | CSCF들 간 |
| Cx/Dx | Diameter | 3875 | I/S-CSCF ↔ PyHSS |
| Rx | Diameter | 3871 | P-CSCF ↔ PCRF |
| Mr | NG | 2223 | P-CSCF ↔ RTPEngine |
| Media | RTP/RTCP | 49000-50000 | UE ↔ RTPEngine |

### 3. 프로토콜 계층

```
┌──────────────────────────────────────────────────┐
│                 Application Layer                │
│  SIP, Diameter, HTTP, DNS                        │
├──────────────────────────────────────────────────┤
│                 Transport Layer                  │
│  UDP (5060, 2152), TCP (3868), SCTP (36412)      │
├──────────────────────────────────────────────────┤
│                 Network Layer                    │
│  IP (192.168.0.x, 172.22.0.x)                    │
├──────────────────────────────────────────────────┤
│                 Data Link Layer                  │
│  Ethernet (br-open5gs, br-volte, eth0)           │
└──────────────────────────────────────────────────┘
```

---

## 보안 및 인증

### 1. LTE AKA (Authentication and Key Agreement)

```
UE → eNodeB → MME → HSS
    1. IMSI 전송
    2. HSS에서 인증 벡터 생성 (K, OPc 사용)
    3. RAND, AUTN 전송
    4. UE에서 RES 계산
    5. 인증 성공 시 NAS 키 생성
```

### 2. IMS AKA

```
UE → P-CSCF → I-CSCF → S-CSCF → PyHSS
    1. SIP REGISTER
    2. 401 Unauthorized (Challenge)
    3. REGISTER + Digest Response
    4. PyHSS에서 인증 확인
    5. 200 OK (등록 완료)
```

### 3. 키 관련 정보 저장

#### MongoDB (Open5GS HSS)
```json
{
  "imsi": "001011234567895",
  "security": {
    "k": "8baf473f2f8fd09487cccbd7097c6862",
    "opc": "11111111111111111111111111111111",
    "amf": "8000"
  }
}
```

#### MySQL (PyHSS)
```sql
-- ims_subscriber 테이블
INSERT INTO ims_subscriber VALUES (
  'sip:001011234567895@ims.mnc001.mcc001.3gppnetwork.org',
  '001011234567895',
  '8baf473f2f8fd09487cccbd7097c6862',
  ...
);
```

---

## 가입자 프로비저닝 (Subscriber Provisioning)

### 자동 프로비저닝 스크립트
- **파일**: `volte-fuzzer/provision_subscribers.sh`
- **기능**:
  1. `.env` 파일에서 UE 정보 자동 추출
  2. Open5GS HSS (MongoDB)에 EPC 가입자 등록
  3. PyHSS (MySQL)에 IMS 가입자 등록
  4. 중복 실행 시 업데이트 (idempotent)

### 가입자 정보 구조

```bash
# .env 파일 예시
UE1_IMSI=001011234567895
UE1_KI=8baf473f2f8fd09487cccbd7097c6862
UE1_OP=11111111111111111111111111111111
UE1_AMF=8000
UE1_MSISDN=9012345678

# 여러 UE 지원
UE2_IMSI=001011234567896
UE2_KI=...
...
```

### APN 설정

#### Internet APN
- **APN 이름**: `internet`
- **IP 대역**: 192.168.100.0/24
- **UPF 인터페이스**: ogstun
- **용도**: 일반 데이터 통신

#### IMS APN
- **APN 이름**: `ims`
- **IP 대역**: 192.168.101.0/24
- **UPF 인터페이스**: ogstun2
- **용도**: VoLTE 통화

---

## 퍼징 환경 (Fuzzing Environment)

### 퍼징 타겟: P-CSCF

#### 선정 이유
1. **UE와의 직접 접점**: 외부 입력 최초 수신
2. **SIP 파싱**: 복잡한 프로토콜 파싱 로직
3. **보안 경계**: 신뢰되지 않은 네트워크에서 접근 가능
4. **상태 머신**: SIP 다이얼로그 관리의 복잡성

#### 공격 벡터
- **SIP 메시지**: REGISTER, INVITE, BYE, CANCEL, ACK 등
- **SIP 헤더**: Via, From, To, Contact, Call-ID 등
- **SDP (Session Description Protocol)**
- **RTP 패킷** (RTPEngine 대상 포함)

#### 퍼징 도구 위치
- **디렉토리**: `volte-fuzzer/fuzzer/`
- **네트워크 접근**: 
  - P-CSCF 컨테이너 (172.22.0.21:5060)
  - 호스트 포트 매핑 (192.168.0.5:5060)

### 로깅 및 모니터링

#### SIP 로그
```bash
# P-CSCF 로그 위치
volte-fuzzer/log/kamailio/pcscf.log

# 실시간 모니터링
docker exec -it pcscf tail -f /var/log/kamailio/kamailio.log
```

#### Open5GS 로그
```bash
# 컴퓨터 1
docker_open5gs/log/open5gs/mme.log
docker_open5gs/log/open5gs/hss.log
docker_open5gs/log/open5gs/upf.log

# 컴퓨터 2
volte-fuzzer/log/open5gs/smf.log
```

#### 네트워크 캡처
```bash
# P-CSCF 컨테이너에서 tcpdump
docker exec pcscf tcpdump -i any -w /tmp/pcscf.pcap port 5060

# 호스트에서 브리지 모니터링
sudo tcpdump -i br-volte -w volte.pcap
```

---

## 배포 및 실행 (Deployment)

### 컴퓨터 1 배포

#### 1. docker_open5gs 시작
```bash
cd /home/jun/Documents/capstone/docker_open5gs

# 환경 변수 확인
cat .env

# 4G VoLTE 스택 배포
docker compose -f 4g-volte-deploy.yaml up -d

# 상태 확인
docker compose -f 4g-volte-deploy.yaml ps
```

#### 2. srsRAN_4G eNodeB 빌드 및 실행
```bash
cd /home/jun/Documents/capstone/srsRAN_4G

# 빌드
mkdir build && cd build
cmake ..
make -j$(nproc)

# 또는 build_trial.sh 사용
cd build
../build_trial.sh

# eNodeB 실행 (SDR 하드웨어 필요)
cd build/srsenb
sudo ./src/srsenb ../../../conf/enb.conf
```

### 컴퓨터 2 배포

#### 1. 환경 설정
```bash
cd /home/jun/Documents/capstone/volte-fuzzer

# .env 파일 생성
cp .env.example .env

# 필수 수정 항목
# - DOCKER_HOST_IP=192.168.0.5 (컴퓨터 2 IP)
# - MME_IP=192.168.0.5 (컴퓨터 2 IP)
# - UE 가입자 정보 (IMSI, KI, OP 등)
```

#### 2. Docker 이미지 빌드
```bash
# 베이스 이미지 빌드 (공통)
docker build -t docker_open5gs ./base

# IMS 베이스 이미지
docker build -t docker_kamailio ./ims_base

# 개별 컴포넌트
docker build -t docker_dns ./dns
docker build -t docker_mysql ./mysql
docker build -t docker_rtpengine ./rtpengine
docker build -t docker_pyhss ./pyhss
```

#### 3. VoLTE 스택 시작
```bash
# 전체 스택 시작
docker compose up -d

# 상태 확인
docker compose ps

# 로그 확인
docker compose logs -f pcscf
```

#### 4. 가입자 프로비저닝
```bash
# 자동 프로비저닝 실행
./provision_subscribers.sh

# 또는 WebUI 사용
# http://192.168.0.5:9999
# 기본 로그인: admin / 1423
```

### 검증 절차

#### 1. EPC 연결 확인
```bash
# MME 로그 확인 (eNodeB S1 연결)
docker exec mme tail -f /open5gs/install/var/log/open5gs/mme.log

# 예상 로그:
# s1ap_accept: connected from 192.168.0.2
# s1ap_setup: S1 Setup Success
```

#### 2. IMS 등록 확인
```bash
# PyHSS 로그 확인
docker exec pyhss tail -f /pyhss/log/pyhss.log

# I-CSCF 등록 확인
docker exec icscf tail -f /var/log/kamailio/kamailio.log
```

#### 3. DNS 해석 확인
```bash
# 컨테이너에서 DNS 쿼리
docker exec pcscf nslookup pcscf.ims.mnc001.mcc001.3gppnetwork.org 172.22.0.15

# 예상 결과:
# Name: pcscf.ims.mnc001.mcc001.3gppnetwork.org
# Address: 172.22.0.21
```

---

## 트러블슈팅 (Troubleshooting)

### 일반적인 문제

#### 1. eNodeB가 MME에 연결되지 않음
**증상**: S1 Setup Failure
**원인**:
- MME IP 불일치 (enb.conf vs .env)
- 방화벽에서 SCTP 36412 차단
- 물리 네트워크 연결 문제

**해결**:
```bash
# MME IP 확인
grep MME_IP docker_open5gs/.env
grep mme_addr srsRAN_4G/conf/enb.conf

# SCTP 연결 테스트
sudo apt install lksctp-tools
sctp_test -H 192.168.0.2 -P 36412 -h 192.168.0.5 -p 36412

# 방화벽 규칙 확인
sudo iptables -L -n | grep 36412
```

#### 2. UE가 IMS에 등록되지 않음
**증상**: SIP REGISTER 실패
**원인**:
- P-CSCF 라우팅 미설정
- DNS 해석 실패
- PyHSS 가입자 미등록

**해결**:
```bash
# P-CSCF 라우팅 확인
docker exec pcscf ip route | grep 192.168.101

# DNS 확인
docker exec pcscf cat /etc/resolv.conf
docker exec pcscf nslookup pcscf.ims.mnc001.mcc001.3gppnetwork.org 172.22.0.15

# PyHSS 가입자 확인
docker exec -it mysql mysql -u root -e "SELECT imsi FROM pyhss.ims_subscriber"
```

#### 3. Docker 컨테이너가 시작되지 않음
**증상**: Container exited with code 1
**원인**:
- 포트 충돌
- 볼륨 마운트 권한 문제
- 환경 변수 누락

**해결**:
```bash
# 포트 사용 확인
sudo netstat -tulpn | grep 5060

# 로그 확인
docker logs pcscf

# 환경 변수 확인
docker exec pcscf env | grep PCSCF_IP
```

#### 4. Docker 네트워크 간 통신 불가
**증상**: 다른 호스트의 컨테이너에 접근 불가
**원인**:
- 서브넷 중복 (172.22.0.0/24)
- 브리지 네트워크 설정 오류
- 라우팅 테이블 문제

**해결**:
```bash
# 네트워크 확인
docker network ls
docker network inspect docker_open5gs_default

# 브리지 확인
ip link show type bridge

# 라우팅 테이블
ip route

# 필요시 네트워크 재생성
docker compose down
docker network prune
docker compose up -d
```

### 로그 수집

#### 전체 로그 수집 스크립트
```bash
#!/bin/bash
LOG_DIR="logs_$(date +%Y%m%d_%H%M%S)"
mkdir -p $LOG_DIR

# Docker 로그
docker compose logs --no-color > $LOG_DIR/docker_compose.log

# 개별 컴포넌트 로그
for container in mongo hss mme sgwc sgwu smf upf pcrf \
                 dns rtpengine pyhss icscf scscf pcscf; do
    docker logs $container > $LOG_DIR/${container}.log 2>&1
done

# 네트워크 상태
docker network inspect docker_open5gs_default > $LOG_DIR/network.json
ip addr > $LOG_DIR/ip_addr.txt
ip route > $LOG_DIR/ip_route.txt

# 포트 상태
netstat -tulpn > $LOG_DIR/netstat.txt

echo "Logs collected in $LOG_DIR"
```

---

## 성능 최적화 (Performance Optimization)

### 1. Docker 리소스 할당

```yaml
# docker-compose.yml에 추가
services:
  pcscf:
    deploy:
      resources:
        limits:
          cpus: '2'
          memory: 2G
        reservations:
          cpus: '1'
          memory: 1G
```

### 2. Kamailio 튜닝

```cfg
# pcscf.cfg
children=8                  # 워커 프로세스 수
tcp_children=8              # TCP 워커 수
tcp_accept_aliases=yes
tcp_connection_lifetime=3605
```

### 3. 네트워크 최적화

```bash
# /etc/sysctl.conf
net.ipv4.ip_forward=1
net.ipv4.tcp_tw_reuse=1
net.core.rmem_max=134217728
net.core.wmem_max=134217728
net.ipv4.udp_rmem_min=16384
net.ipv4.udp_wmem_min=16384
```

---

## 보안 고려사항 (Security Considerations)

### 1. 프로덕션 환경 주의사항
- ⚠️ 이 환경은 **테스트/연구 목적**으로만 사용
- ⚠️ 기본 비밀번호 변경 필수
- ⚠️ 방화벽 설정 필수 (외부 접근 차단)

### 2. 변경 필요 항목

#### MySQL 루트 비밀번호
```bash
# mysql/Dockerfile 수정
ENV MYSQL_ROOT_PASSWORD=your_secure_password
```

#### MongoDB 인증
```yaml
# docker-compose.yml
mongo:
  environment:
    MONGO_INITDB_ROOT_USERNAME: admin
    MONGO_INITDB_ROOT_PASSWORD: your_secure_password
```

#### WebUI 로그인
```bash
# 초기 접속 후 즉시 변경
http://192.168.0.5:9999
기본: admin / 1423
```

### 3. 네트워크 격리

```bash
# 외부 접근 차단 (iptables 예시)
sudo iptables -A INPUT -s 192.168.0.0/24 -j ACCEPT
sudo iptables -A INPUT -p tcp --dport 5060 -j DROP
sudo iptables -A INPUT -p tcp --dport 9999 -j DROP
```

---

## 참고 자료 (References)

### 프로젝트 링크
1. **Open5GS**: https://github.com/open5gs/open5gs
2. **srsRAN_4G**: https://github.com/srsran/srsRAN_4G
3. **Kamailio**: https://github.com/kamailio/kamailio
4. **PyHSS**: https://github.com/nickvsnetworking/pyhss
5. **docker_open5gs**: https://github.com/herlesupreeth/docker_open5gs

### 문서
1. **3GPP TS 23.401**: LTE 아키텍처
2. **3GPP TS 23.228**: IMS 아키텍처
3. **RFC 3261**: SIP 프로토콜
4. **RFC 4566**: SDP
5. **Open5GS Docs**: https://open5gs.org/docs/

### 도구
1. **Wireshark**: 패킷 분석
2. **SIPp**: SIP 테스트 도구
3. **tcpdump**: 네트워크 캡처
4. **Diameter 디버거**: Diameter 메시지 분석

---

## AI를 위한 요약 (Summary for AI)

### 핵심 구조
```
시스템 = 2대의 물리 컴퓨터 (분산 아키텍처)

컴퓨터 1 (192.168.0.2):
  - srsRAN_4G eNodeB (네이티브, SDR 연결)
  - docker_open5gs (설치되어 있으나 미사용)

컴퓨터 2 (192.168.0.5) ⭐ 메인 시스템:
  - volte-fuzzer (Docker Compose)
    * 전체 EPC (HSS, MME, SGW-C/U, SMF, UPF, PCRF)
    * 전체 IMS (P/I/S-CSCF, PyHSS, RTPEngine, DNS)
    * P-CSCF (퍼징 타겟)
```

### 중요 IP 매핑
```
물리 네트워크 (192.168.0.0/24):
  - 192.168.0.1: ipTIME 공유기 (게이트웨이)
  - 192.168.0.2: 컴퓨터 1 (eNodeB만)
  - 192.168.0.5: 컴퓨터 2 (전체 EPC + IMS)

Docker 네트워크 (172.22.0.0/24, 컴퓨터 2에만 존재):
  - EPC: 
    * 172.22.0.2: MongoDB
    * 172.22.0.3: HSS
    * 172.22.0.4: PCRF
    * 172.22.0.9: MME ⭐
    * 172.22.0.5-0.8: SGW-C/U, SMF, UPF
  - IMS:
    * 172.22.0.15: DNS
    * 172.22.0.16: RTPEngine
    * 172.22.0.17: MySQL
    * 172.22.0.18: PyHSS
    * 172.22.0.19: I-CSCF
    * 172.22.0.20: S-CSCF
    * 172.22.0.21: P-CSCF 🎯 (퍼징 타겟)

UE IP 대역 (GTP 터널, 컴퓨터 2의 UPF에서 할당):
  - Internet APN: 192.168.100.0/24
  - IMS APN: 192.168.101.0/24
```

### 데이터 흐름
```
UE → eNodeB (컴퓨터 1) → MME (컴퓨터 2) → HSS (컴퓨터 2) [인증]
UE → eNodeB (컴퓨터 1) → SGW (컴퓨터 2) → UPF (컴퓨터 2) → Internet [데이터]
UE → UPF (컴퓨터 2) → P-CSCF (컴퓨터 2) → I/S-CSCF (컴퓨터 2) [SIP]
UE ↔ RTPEngine (컴퓨터 2) ↔ UE [음성/미디어]
```

### 퍼징 포인트
```
타겟: P-CSCF (172.22.0.21:5060)
프로토콜: SIP, SDP, RTP
접근: 호스트 포트 매핑 (192.168.0.5:5060)
```

---

**문서 작성일**: 2025-12-17  
**버전**: 1.0  
**작성자**: 캡스톤 프로젝트 팀
