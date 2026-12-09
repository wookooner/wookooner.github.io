---
title: "kCFG"
ko: "커널 제어 흐름 보호"
kind: mitigation
aliases: ["Kernel Control Flow Guard", "Kernel CFG"]
summary: "Kernel Control Flow Guard. 커널의 간접 호출(함수 포인터 호출)이 미리 등록된 유효한 함수 시작 주소로만 가도록 검사하는 기능."
related: ["[[Kernel CET]]", "[[HVCI]]", "[[NX]]"]
status: draft
---

## 어떻게 쓰이나

- 컴파일러가 간접 호출 앞에 검사 코드(`_guard_dispatch_icall`)를 넣고, 유효한 대상 주소는 비트맵으로 관리한다.
- 함수 포인터를 덮어써 임의 주소로 점프하는 공격을 어렵게 한다.
- 비트맵 보호를 위해 [[VBS]]/[[HVCI]]가 켜져 있을 때 완전하게 동작한다(확인 필요).

## 헷갈리는 점

- **리턴 주소(ROP)는 검사하지 않는다.** 그건 [[Kernel CET]]의 shadow stack 몫.
- 유효한 함수 시작 주소로의 호출은 통과하므로, 정상 함수를 악용하는 기법은 막지 못한다.
