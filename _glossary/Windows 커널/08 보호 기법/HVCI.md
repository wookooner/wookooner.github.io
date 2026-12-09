---
title: "HVCI"
ko: "하이퍼바이저 보호 코드 무결성 (메모리 무결성)"
kind: mitigation
aliases: ["Memory Integrity", "메모리 무결성", "Hypervisor-protected Code Integrity", "HVCI enabled"]
summary: "Hypervisor-protected Code Integrity. 커널 코드 서명 검사를 VTL1에서 하고, 커널 메모리가 \"쓰기 가능 + 실행 가능\"이 동시에 될 수 없게 하이퍼바이저가 강제하는 기능. Windows 설정 이름은 \"메모리 무결성\"."
related: ["[[VBS]]", "[[DSE]]", "[[PTE]]", "[[KDP]]", "[[Token stealing]]"]
status: draft
---

## 어떻게 쓰이나

- 하이퍼바이저의 2단계 페이지 테이블(SLAT/EPT)로 커널 페이지 권한을 강제한다. VTL0 커널이 [[PTE]]를 바꿔도 실제 권한은 바뀌지 않는다.
- 결과: 서명되지 않은 코드를 커널에서 실행할 수 없다(셸코드 실행 차단).
- [[Vulnerable Driver Blocklist]]도 HVCI가 켜지면 함께 강제된다.

## 헷갈리는 점

- **데이터만 바꾸는 공격은 막지 못한다.** 예: [[Token stealing]], 특권 비트 변경. 이런 이유로 HVCI 환경의 익스플로잇은 data-only로 간다.
- 호환되지 않는 드라이버가 있으면 켜지지 않는다(설정 화면에 표시).

## 확인 방법

- Windows 보안 → 장치 보안 → 코어 격리 → 메모리 무결성; `msinfo32`
