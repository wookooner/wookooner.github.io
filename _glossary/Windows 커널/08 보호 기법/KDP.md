---
title: "KDP"
ko: "커널 데이터 보호"
kind: mitigation
aliases: ["Kernel Data Protection", "MmProtectDriverSection"]
summary: "Kernel Data Protection. 중요한 커널 데이터를 VBS로 읽기 전용으로 만들어 커널 쓰기 공격에서 보호하는 기능(Windows 10 2004+)."
related: ["[[VBS]]", "[[HVCI]]", "[[DSE]]", "[[PatchGuard]]"]
status: draft
---

## 어떻게 쓰이나

- 정적 KDP: 드라이버의 특정 섹션을 초기화 후 읽기 전용으로 잠금(`MmProtectDriverSection`).
- 동적 KDP: 보호된 풀(secure pool)에 할당한 데이터를 읽기 전용으로 관리.
- 예: [[DSE]]의 `g_CiOptions` 같은 보안 설정 변수 보호.

## 헷갈리는 점

- 모든 데이터를 보호하지는 않는다. [[EPROCESS|_EPROCESS]]의 `Token` 같은 자주 바뀌는 데이터는 대상이 아니다.
- [[VBS]]가 켜져 있어야 동작한다.
