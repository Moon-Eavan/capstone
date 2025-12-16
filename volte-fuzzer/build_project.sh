#!/bin/bash
#
# Open5GS & Kamailio VoLTE 퍼징 환경 빌드 및 시작 스크립트
#
# 이 스크립트는 다음을 수행합니다:
# 1. open5gs 베이스 이미지 (docker_open5gs) 빌드
# 2. kamailio 베이스 이미지 (docker_kamailio) 빌드
# 3. volte_network 환경의 모든 서비스(커스텀 pcscf 포함) 빌드 및 시작
#

# adb 데몬을 먼저 올려 안드로이드 단말/에뮬레이터 연결을 확보합니다.
if command -v adb >/dev/null 2>&1; then
  echo "⚙️  Starting adb server..."
  adb start-server >/dev/null 2>&1 || true
else
  echo "⚠️  adb 명령을 찾을 수 없어 건너뜁니다."
fi

# 스크립트 실행 중 오류가 발생하면 즉시 중단합니다.
set -e

# --- 1. open5gs 베이스 이미지 빌드 ---
echo "🚀 [1/4] Building docker_open5gs base image..."
echo "(This may take several minutes due to --no-cache)"
cd base
docker build --force-rm -t docker_open5gs .
cd ..
echo "✅ [1/4] Finished building docker_open5gs"


# --- 2. kamailio 베이스 이미지 빌드 ---
echo "🚀 [2/4] Building docker_kamailio base image..."
cd ims_base
docker build --force-rm -t docker_kamailio .
cd ..
echo "✅ [2/4] Finished building docker_kamailio"


# --- 3. volte_network (퍼저 환경) 빌드 ---
echo "🚀 [3/4] Building volte_network services (pcscf, dns, mysql...)"
# --build 플래그는 pcscf.Dockerfile 등 compose 파일 내의 build 지시어를 실행합니다.
docker compose build


# --- 4. volte_network (퍼저 환경) 시작 ---
echo "🚀 [4/4] Starting all VoLTE Fuzzing Environment containers..."
# --force-recreate: 이미지가 변경되었으므로 컨테이너를 강제로 다시 만듭니다.
docker compose up --force-recreate

echo "🎉 --- All services are up and running! ---"
echo " "
echo "To check the pcscf (fuzzer) logs, run:"
echo "cd volte_network && docker compose logs -f pcscf"
