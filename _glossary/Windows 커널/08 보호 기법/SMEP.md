---
title: "SMEP"
ko: "커널 모드 사용자 페이지 실행 방지"
kind: mitigation
aliases: ["Supervisor Mode Execution Prevention"]
summary: "Supervisor Mode Execution Prevention. 커널 모드에서 사용자 모드 페이지의 코드를 실행하면 CPU가 막는 기능."
defined_in: "CPU 기능 (Intel/AMD) · CR4.SMEP"
related: ["[[PTE]]", "[[NX]]", "[[HVCI]]", "[[Kernel mode]]", "[[SMAP]]"]
status: draft
---

## 어떻게 쓰이나

- CR4 레지스터 20번 비트로 켠다. Windows 8부터 지원 CPU에서 사용한다.
- 옛 커널 익스플로잇은 사용자 메모리에 셸코드를 두고 커널 실행 흐름을 그쪽으로 돌렸다. SMEP가 이를 막는다.
- 위반 시 페이지 폴트 → [[Bug check]].

## 헷갈리는 점

- 짝 기능 SMAP(CR4 21번 비트, 커널의 사용자 메모리 *접근* 차단)은 Windows가 일반적으로 전면 사용하지 않는다(확인 필요).
- [[PTE]]의 U/S 비트를 바꾸거나 CR4를 바꿔 우회하는 기법이 알려져 있다. [[HVCI]]·[[PatchGuard]]가 이런 조작을 어렵게 만든다.

## 확인 방법

- WinDbg: `r cr4` (20번 비트)
