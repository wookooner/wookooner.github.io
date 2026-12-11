---
title: "IRQL"
ko: "인터럽트 요청 수준"
kind: concept
aliases: ["HIGH_LEVEL", "KIRQL", "KeGetCurrentIrql"]
summary: "Interrupt Request Level. 지금 CPU가 어떤 우선순위로 돌고 있는지 나타내는 값. 높을수록 할 수 있는 일이 줄어든다."
related: ["[[DPC]]", "[[APC]]", "[[Page fault]]", "[[Bug check codes]]", "[[POOL_TYPE]]", "[[APC_LEVEL]]", "[[DISPATCH_LEVEL]]", "[[PASSIVE_LEVEL]]"]
status: draft
---

## 어떻게 쓰이나

- x64 주요 값: `PASSIVE_LEVEL`(0, 일반 스레드) · `APC_LEVEL`(1) · `DISPATCH_LEVEL`(2, 스케줄러·[[DPC]]) · 그 위는 하드웨어 인터럽트 … `HIGH_LEVEL`(15).
- x64에서는 CR8 레지스터가 현재 IRQL을 담는다. `KeGetCurrentIrql()`로 읽는다.
- WDK 문서의 각 함수 설명에 "IRQL <= DISPATCH_LEVEL에서 호출 가능" 같은 조건이 꼭 붙어 있다.

## 헷갈리는 점

- **`DISPATCH_LEVEL` 이상에서는 페이지 아웃될 수 있는 메모리(PagedPool, 사용자 메모리)를 건드리면 안 된다.** 페이지 폴트를 처리할 수 없어서 `IRQL_NOT_LESS_OR_EQUAL`(0xA) / `DRIVER_IRQL_NOT_LESS_OR_EQUAL`(0xD1)로 죽는다. → [[Bug check codes]]
- `DISPATCH_LEVEL` 이상에서는 대기(wait)도 못 한다.
- IRQL은 스레드 우선순위와 다른 개념이다. IRQL은 CPU 단위.

## 확인 방법

- WinDbg: `!irql`
