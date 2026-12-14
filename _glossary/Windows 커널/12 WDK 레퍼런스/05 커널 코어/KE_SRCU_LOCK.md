---
title: "KE_SRCU_LOCK"
ko: "SRCU 잠금 컨텍스트"
kind: struct
summary: "KE_SRCU_LOCK 구조체는 SRCU 읽기 쪽 임계 영역에서 사용되는 잠금 컨텍스트를 나타낸다."
defined_in: "wdm.h"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[KeSrcuReadLock]]", "[[KeSrcuReadUnlock]]", "[[KeRcuReadLock]]", "[[KeRcuReadUnlock]]", "[[KeSrcuAllocate]]", "[[KeSrcuSynchronize]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-ke_srcu_lock"
---

## 공식 설명

> The KE_SRCU_LOCK structure represents the lock context used in SRCU read-side critical sections.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Windows 11, version 24H2 |

## 필드

- [[KE_SRCU_LOCK.Placeholder[2]|Placeholder[2]]] — SRCU 락 불투명 저장소

## 출처

- Microsoft Learn: [KE_SRCU_LOCK](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-ke_srcu_lock)
