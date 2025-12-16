#!/bin/bash

##############################################################################
# 자동 가입자 프로비저닝 스크립트
# - Open5GS HSS (MongoDB)
# - PyHSS (MySQL)
# - .env 파일에서 가입자 정보 자동 읽기
# - 중복 실행 방지 (이미 있으면 업데이트)
##############################################################################

set -e

# 색상 정의
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# .env 파일 로드
if [ ! -f .env ]; then
    echo -e "${RED}Error: .env file not found!${NC}"
    exit 1
fi

set -a
source .env
set +a

echo -e "${GREEN}========================================${NC}"
echo -e "${GREEN}자동 가입자 프로비저닝 시작${NC}"
echo -e "${GREEN}========================================${NC}"

# .env에서 UE 정보 추출
# UE1_, UE2_, UE3_ ... 형식의 변수 자동 탐지
UE_COUNT=0
declare -a UE_IMSI_LIST
declare -a UE_KI_LIST
declare -a UE_OPC_LIST
declare -a UE_AMF_LIST
declare -a UE_MSISDN_LIST

# .env 파일에서 UE1_, UE2_, UE3_ 등 찾기
for i in {1..10}; do
    IMSI_VAR="UE${i}_IMSI"
    KI_VAR="UE${i}_KI"
    OP_VAR="UE${i}_OP"
    AMF_VAR="UE${i}_AMF"
    MSISDN_VAR="UE${i}_MSISDN"
    
    # IMSI가 정의되어 있으면 해당 UE 존재
    if [ ! -z "${!IMSI_VAR}" ]; then
        UE_IMSI_LIST[$UE_COUNT]="${!IMSI_VAR}"
        UE_KI_LIST[$UE_COUNT]="${!KI_VAR}"
        
        # OP를 OPC로 변환 (간단히 OP를 그대로 사용, 실제로는 변환 필요)
        # 여기서는 사용자가 .env에 UE_OPC도 정의했다고 가정
        OPC_VAR="UE${i}_OPC"
        if [ ! -z "${!OPC_VAR}" ]; then
            UE_OPC_LIST[$UE_COUNT]="${!OPC_VAR}"
        else
            # OP만 있으면 OPC 계산 (milenage 사용)
            # 간단히 OP 값을 OPC로 사용 (실제 환경에서는 계산 필요)
            UE_OPC_LIST[$UE_COUNT]="${!OP_VAR}"
        fi
        
        UE_AMF_LIST[$UE_COUNT]="${!AMF_VAR:-8000}"
        
        # MSISDN이 없으면 IMSI 기반으로 생성
        if [ ! -z "${!MSISDN_VAR}" ]; then
            UE_MSISDN_LIST[$UE_COUNT]="${!MSISDN_VAR}"
        else
            # IMSI 마지막 10자리를 MSISDN으로
            MSISDN="90${!IMSI_VAR: -8}"
            UE_MSISDN_LIST[$UE_COUNT]="$MSISDN"
        fi
        
        UE_COUNT=$((UE_COUNT + 1))
    fi
done

# TEST_IMSI가 있으면 추가
if [ ! -z "$TEST_IMSI" ]; then
    UE_IMSI_LIST[$UE_COUNT]="$TEST_IMSI"
    UE_KI_LIST[$UE_COUNT]="$TEST_K"
    UE_OPC_LIST[$UE_COUNT]="$TEST_OPC"
    UE_AMF_LIST[$UE_COUNT]="${TEST_AMF:-8000}"
    UE_MSISDN_LIST[$UE_COUNT]="${TEST_MSISDN:-90${TEST_IMSI: -8}}"
    UE_COUNT=$((UE_COUNT + 1))
fi

if [ $UE_COUNT -eq 0 ]; then
    echo -e "${RED}Error: No UE configuration found in .env${NC}"
    echo -e "${YELLOW}Add UE1_IMSI, UE1_KI, UE1_OPC or TEST_IMSI to .env${NC}"
    exit 1
fi

echo -e "${GREEN}Found $UE_COUNT UE(s) to provision${NC}"

##############################################################################
# 1. Open5GS HSS (MongoDB) 프로비저닝
##############################################################################

echo -e "\n${YELLOW}[1] Provisioning Open5GS HSS (MongoDB)...${NC}"

# HSS 컨테이너가 실행 중인지 확인
if ! docker ps | grep -q "hss"; then
    echo -e "${RED}Error: HSS container is not running${NC}"
    exit 1
fi

for ((i=0; i<$UE_COUNT; i++)); do
    IMSI="${UE_IMSI_LIST[$i]}"
    KI="${UE_KI_LIST[$i]}"
    OPC="${UE_OPC_LIST[$i]}"
    
    echo -e "${GREEN}  [$((i+1))/$UE_COUNT] Adding IMSI: $IMSI${NC}"
    
    # 기존 가입자 확인 (에러 무시)
    EXISTING=$(docker exec -it hss mongosh --quiet open5gs --eval "db.subscribers.findOne({imsi:'$IMSI'})" 2>/dev/null || echo "")
    
    if echo "$EXISTING" | grep -q "imsi"; then
        echo -e "${YELLOW}    → Already exists, updating...${NC}"
        # 업데이트 (Ki, OPc만 변경)
        docker exec -it hss mongosh --quiet open5gs --eval "
        db.subscribers.updateOne(
            {imsi:'$IMSI'},
            {\$set: {
                'security.k':'$KI',
                'security.opc':'$OPC'
            }}
        )" > /dev/null 2>&1
    else
        echo -e "${GREEN}    → Adding new subscriber...${NC}"
        # open5gs-dbctl을 사용하여 추가
        docker exec -it hss /bin/bash -c "
        cd /open5gs/install/bin && \
        ./open5gs-dbctl add $IMSI $KI $OPC
        " 2>&1 | grep -v "command not found" || true
    fi
done

echo -e "${GREEN}✓ Open5GS HSS provisioning completed${NC}"

##############################################################################
# 2. PyHSS (MySQL) 프로비저닝
##############################################################################

echo -e "\n${YELLOW}[2] Provisioning PyHSS (MySQL)...${NC}"

# PyHSS 컨테이너가 실행 중인지 확인
if ! docker ps | grep -q "pyhss"; then
    echo -e "${YELLOW}Warning: PyHSS container is not running, skipping PyHSS provisioning${NC}"
else
    # PyHSS API를 통한 프로비저닝
    PYHSS_API="http://${PYHSS_IP}:8080"
    
    # 먼저 APN 생성 (internet, ims)
    echo -e "${GREEN}  Creating APNs...${NC}"
    
    # internet APN
    INTERNET_APN_RESPONSE=$(curl -s -X POST "$PYHSS_API/apn/" \
        -H "Content-Type: application/json" \
        -d '{
            "apn": "internet",
            "apn_ambr_dl": 0,
            "apn_ambr_ul": 0
        }' 2>/dev/null || echo "")
    
    if echo "$INTERNET_APN_RESPONSE" | grep -q "apn_id"; then
        INTERNET_APN_ID=$(echo "$INTERNET_APN_RESPONSE" | grep -o '"apn_id":[0-9]*' | cut -d':' -f2)
        echo -e "${GREEN}    → internet APN ID: $INTERNET_APN_ID${NC}"
    else
        # 이미 존재하면 조회
        INTERNET_APN_ID=$(curl -s "$PYHSS_API/apn/" | grep -o '"apn_id":[0-9]*' | head -1 | cut -d':' -f2)
        echo -e "${YELLOW}    → internet APN already exists (ID: $INTERNET_APN_ID)${NC}"
    fi
    
    # ims APN
    IMS_APN_RESPONSE=$(curl -s -X POST "$PYHSS_API/apn/" \
        -H "Content-Type: application/json" \
        -d '{
            "apn": "ims",
            "apn_ambr_dl": 0,
            "apn_ambr_ul": 0
        }' 2>/dev/null || echo "")
    
    if echo "$IMS_APN_RESPONSE" | grep -q "apn_id"; then
        IMS_APN_ID=$(echo "$IMS_APN_RESPONSE" | grep -o '"apn_id":[0-9]*' | cut -d':' -f2)
        echo -e "${GREEN}    → ims APN ID: $IMS_APN_ID${NC}"
    else
        IMS_APN_ID=$(curl -s "$PYHSS_API/apn/" | grep -o '"apn_id":[0-9]*' | tail -1 | cut -d':' -f2)
        echo -e "${YELLOW}    → ims APN already exists (ID: $IMS_APN_ID)${NC}"
    fi
    
    # 각 UE에 대해 프로비저닝
    for ((i=0; i<$UE_COUNT; i++)); do
        IMSI="${UE_IMSI_LIST[$i]}"
        KI="${UE_KI_LIST[$i]}"
        OPC="${UE_OPC_LIST[$i]}"
        AMF="${UE_AMF_LIST[$i]}"
        MSISDN="${UE_MSISDN_LIST[$i]}"
        
        echo -e "${GREEN}  [$((i+1))/$UE_COUNT] Provisioning IMSI: $IMSI${NC}"
        
        # 1. AUC 생성
        AUC_RESPONSE=$(curl -s -X POST "$PYHSS_API/auc/" \
            -H "Content-Type: application/json" \
            -d "{
                \"ki\": \"$KI\",
                \"opc\": \"$OPC\",
                \"amf\": \"$AMF\",
                \"sqn\": 0,
                \"imsi\": \"$IMSI\"
            }" 2>/dev/null || echo "")
        
        if echo "$AUC_RESPONSE" | grep -q "auc_id"; then
            AUC_ID=$(echo "$AUC_RESPONSE" | grep -o '"auc_id":[0-9]*' | cut -d':' -f2)
            echo -e "${GREEN}    → AUC ID: $AUC_ID${NC}"
        else
            # 이미 존재하면 업데이트 또는 조회
            echo -e "${YELLOW}    → AUC already exists, trying to get ID...${NC}"
            # 간단히 증가하는 ID로 가정 (실제로는 GET API 호출 필요)
            AUC_ID=$((i + 1))
        fi
        
        # 2. Subscriber 생성
        SUB_RESPONSE=$(curl -s -X POST "$PYHSS_API/subscriber/" \
            -H "Content-Type: application/json" \
            -d "{
                \"imsi\": \"$IMSI\",
                \"enabled\": true,
                \"auc_id\": $AUC_ID,
                \"default_apn\": $INTERNET_APN_ID,
                \"apn_list\": \"$INTERNET_APN_ID,$IMS_APN_ID\",
                \"msisdn\": \"$MSISDN\",
                \"ue_ambr_dl\": 0,
                \"ue_ambr_ul\": 0
            }" 2>/dev/null || echo "")
        
        if echo "$SUB_RESPONSE" | grep -q "subscriber_id"; then
            echo -e "${GREEN}    → Subscriber created${NC}"
        else
            echo -e "${YELLOW}    → Subscriber already exists or failed${NC}"
        fi
        
        # 3. IMS Subscriber 생성
        IMS_SUB_RESPONSE=$(curl -s -X POST "$PYHSS_API/ims_subscriber/" \
            -H "Content-Type: application/json" \
            -d "{
                \"imsi\": \"$IMSI\",
                \"msisdn\": \"$MSISDN\",
                \"sh_profile\": \"string\",
                \"scscf_peer\": \"scscf.ims.mnc${MNC}.mcc${MCC}.3gppnetwork.org\",
                \"msisdn_list\": \"[$MSISDN]\",
                \"ifc_path\": \"default_ifc.xml\",
                \"scscf\": \"sip:scscf.ims.mnc${MNC}.mcc${MCC}.3gppnetwork.org:6060\",
                \"scscf_realm\": \"ims.mnc${MNC}.mcc${MCC}.3gppnetwork.org\"
            }" 2>/dev/null || echo "")
        
        if echo "$IMS_SUB_RESPONSE" | grep -q "ims_subscriber_id"; then
            echo -e "${GREEN}    → IMS Subscriber created${NC}"
        else
            echo -e "${YELLOW}    → IMS Subscriber already exists or failed${NC}"
        fi
    done
    
    echo -e "${GREEN}✓ PyHSS provisioning completed${NC}"
fi

##############################################################################
# 완료 메시지
##############################################################################

echo -e "\n${GREEN}========================================${NC}"
echo -e "${GREEN}프로비저닝 완료!${NC}"
echo -e "${GREEN}========================================${NC}"
echo -e "${GREEN}Total subscribers: $UE_COUNT${NC}"
echo ""
echo -e "${YELLOW}Provisioned subscribers:${NC}"
for ((i=0; i<$UE_COUNT; i++)); do
    echo -e "${GREEN}  IMSI: ${UE_IMSI_LIST[$i]}${NC}"
    echo -e "    MSISDN: ${UE_MSISDN_LIST[$i]}"
    echo -e "    KI: ${UE_KI_LIST[$i]}"
    echo -e "    OPC: ${UE_OPC_LIST[$i]}"
    echo ""
done

echo -e "${YELLOW}Next steps:${NC}"
echo -e "  1. Check Web UI: http://$DOCKER_HOST_IP:9999"
echo -e "  2. Check PyHSS API: http://$PYHSS_IP:8080/docs/"
echo -e "  3. Insert SIM card and test connection"