---
title: "KeSrcuAllocate"
ko: "SRCU 파티션 할당"
kind: function
summary: "KeSrcuAllocate 루틴은 동기화 목적으로 SRCU(Sleepable Read-Copy-Update) 파티션을 할당하고 초기화한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[KeSrcuFree]]", "[[KeSrcuReadLock]]", "[[KeSrcuReadUnlock]]", "[[KeSrcuSynchronize]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kesrcuallocate"
---

## 공식 설명

> The KeSrcuAllocate routine allocates and initializes a Sleepable Read-Copy-Update (SRCU) partition for synchronization purposes.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | < DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Tag` | in | A four-character tag value used to identify this SRCU instance. |  |

## 반환값

KeSrcuAllocate returns a pointer to the allocated SRCU instance on success, or NULL if the allocation fails.

## 출처

- Microsoft Learn: [KeSrcuAllocate](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kesrcuallocate)
