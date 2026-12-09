---
title: "BYOVD"
ko: "취약 드라이버 직접 반입"
kind: concept
aliases: ["Bring Your Own Vulnerable Driver", "Vulnerable driver"]
summary: "Bring Your Own Vulnerable Driver. 관리자 권한을 가진 공격자가 정식 서명된 취약 드라이버를 직접 설치해 그 취약점으로 커널 권한을 얻는 기법."
related: ["[[DSE]]", "[[Vulnerable Driver Blocklist]]", "[[HVCI]]", "[[Kernel callbacks]]", "[[LPE]]"]
status: draft
---

## 어떻게 쓰이나

- 서명은 정상이라 [[DSE]]를 통과한다. 드라이버의 [[IOCTL]]이 물리 메모리·MSR·임의 주소 접근을 그대로 허용하는 경우가 많다.
- 용도: EDR·백신 끄기([[Kernel callbacks]] 제거, [[PPL]] 해제, [[ETW]] 차단), 루트킷 설치.
- 랜섬웨어·APT 공격에서 꾸준히 보고된다.

## 헷갈리는 점

- 대응: [[Vulnerable Driver Blocklist]], [[HVCI]], App Control(WDAC) 정책, 드라이버 로드 이벤트 감시.
- 관리자 권한이 전제라 Microsoft 기준상 관리자→커널은 보안 경계가 아니다(최신 기준 확인). 그래서 "서드파티 드라이버 취약점"으로 각 벤더에 따로 보고되는 경우가 많다.
