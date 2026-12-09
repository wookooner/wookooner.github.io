---
title: "PatchGuard"
ko: "커널 패치 보호"
kind: mitigation
aliases: ["Kernel Patch Protection", "KPP", "CRITICAL_STRUCTURE_CORRUPTION"]
summary: "Kernel Patch Protection. x64 커널의 중요한 코드·구조체가 바뀌었는지 주기적으로 검사하고, 바뀌었으면 시스템을 멈추는 기능."
defined_in: "ntoskrnl.exe · x64 전용"
related: ["[[SSDT]]", "[[IDT]]", "[[MSR]]", "[[KDP]]", "[[HVCI]]"]
status: draft
---

## 어떻게 쓰이나

- 감시 대상(예): 커널 코드, [[SSDT]], [[IDT]], GDT, 시스템 콜 [[MSR]], 일부 커널 리스트·객체.
- 변조를 발견하면 `CRITICAL_STRUCTURE_CORRUPTION`(0x109) [[Bug check]].
- 검사 시점이 무작위이고 코드가 난독화되어 있다.

## 헷갈리는 점

- **바로 막는 게 아니라 나중에 발견하면 멈춘다.** 그래서 짧은 시간의 조작은 들키지 않을 수 있다.
- 부팅 시 커널 디버거를 붙이면 꺼진다(디버깅 편의). → [[Kernel debug settings]]
- 데이터만 바꾸는 공격([[Token stealing]] 등)은 대부분 감시 대상이 아니다. 이런 데이터 보호는 [[KDP]] 몫.
