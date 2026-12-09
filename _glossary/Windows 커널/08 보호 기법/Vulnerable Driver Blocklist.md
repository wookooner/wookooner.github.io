---
title: "Vulnerable Driver Blocklist"
ko: "Microsoft 취약 드라이버 차단 목록"
kind: mitigation
aliases: ["Driver blocklist", "취약 드라이버 차단 목록", "DriverSiPolicy"]
summary: "알려진 취약·악성 드라이버의 로드를 막는 Microsoft 차단 목록. BYOVD 공격에 대한 대표적 대응."
related: ["[[BYOVD]]", "[[DSE]]", "[[HVCI]]"]
status: draft
---

## 어떻게 쓰이나

- Windows 11 22H2부터 기본으로 켜져 있다(그 전에는 HVCI·S 모드 등에서). 목록은 OS 업데이트와 함께 갱신된다.
- App Control for Business(WDAC) 정책 형식으로 배포된다.
- [[HVCI]]가 켜져 있으면 함께 강제된다.

## 헷갈리는 점

- 갱신 주기가 길어서 새로 알려진 취약 드라이버가 한동안 목록에 없을 수 있다. 조직은 최신 권장 차단 규칙을 WDAC로 직접 적용하기도 한다.
- 목록에 있다고 그 드라이버 파일이 시스템에서 지워지는 건 아니다. 로드만 막는다.

## 확인 방법

- Windows 보안 → 장치 보안 → 코어 격리 → "Microsoft 취약 드라이버 차단 목록"
