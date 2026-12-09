---
title: "LPE"
ko: "로컬 권한 상승"
kind: concept
aliases: ["Local Privilege Escalation", "EoP", "Elevation of Privilege", "권한 상승", "로컬 권한 상승", "Privilege escalation"]
summary: "Local Privilege Escalation. 이미 컴퓨터에서 코드를 실행할 수 있는 공격자가 더 높은 권한(관리자, SYSTEM, 커널)을 얻는 것."
related: ["[[Token stealing]]", "[[Arbitrary read-write]]", "[[Info leak]]", "[[SYSTEM account]]", "[[BYOVD]]"]
status: draft
---

## 어떻게 쓰이나

- 출발: 일반 사용자(Medium), 샌드박스([[AppContainer]], Low IL), 서비스 계정 → 목표: [[SYSTEM account|SYSTEM]] 또는 커널 코드 실행.
- 커널 버그로 가는 전형적 흐름(개념): 버그 → 메모리 조작 능력([[Arbitrary read-write]]) → 주소 파악([[Info leak]], [[KASLR]] 우회) → 권한 데이터 변경([[Token stealing]]) → SYSTEM.
- Microsoft 분류로는 EoP(Elevation of Privilege).

## 헷갈리는 점

- 원격 코드 실행(RCE)과 짝으로 쓰인다. 공격 체인은 보통 RCE로 들어와 LPE로 권한을 올린다.
- Microsoft 보안 서비스 기준에서는 "관리자 → 커널"을 방어 대상 보안 경계로 보지 않는다(최신 기준 문서로 확인). 그래서 관리자 권한이 전제인 버그는 적격성이 달라질 수 있다.
