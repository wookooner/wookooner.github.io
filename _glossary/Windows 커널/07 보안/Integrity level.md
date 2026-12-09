---
title: "무결성 수준"
ko: "Integrity level"
kind: concept
aliases: ["Integrity level", "IL", "Mandatory Integrity Control", "MIC", "Low integrity", "Medium integrity", "High integrity"]
summary: "프로세스와 객체에 붙는 신뢰 등급(Low/Medium/High/System). 낮은 등급이 높은 등급 객체에 쓰지 못하게 막는다."
related: ["[[TOKEN]]", "[[SID]]", "[[Access check]]", "[[AppContainer]]"]
status: draft
---

## 어떻게 쓰이나

- 등급과 SID: Untrusted(`S-1-16-0`), Low(`S-1-16-4096`), Medium(`S-1-16-8192`, 일반 사용자), High(`S-1-16-12288`, 관리자 권한 실행), System(`S-1-16-16384`).
- 프로세스 등급은 [[TOKEN|토큰]]에, 객체 등급은 [[Security descriptor|SACL]]의 Mandatory Label ACE에 있다.
- 기본 정책은 No-Write-Up: 낮은 등급은 높은 등급 객체에 쓰기 불가.

## 헷갈리는 점

- [[Access check|접근 검사]]에서 무결성 검사가 DACL 검사보다 먼저 일어난다.
- Low 프로세스(옛 브라우저 보호 모드)도 여러 커널 정보 조회 API를 쓸 수 있었는데, 최근 빌드는 Low/[[AppContainer]]에서 커널 주소 누출을 막는 제한을 늘리고 있다(버전별 확인).

## 확인 방법

- 명령: `whoami /groups` (Mandatory Label 줄); Process Explorer의 Integrity 열
