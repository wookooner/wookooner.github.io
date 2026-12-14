---
title: "KeSrcuFree"
ko: "SRCU 파티션 해제"
kind: function
summary: "KeSrcuFree 루틴은 SRCU(Sleepable Read-Copy-Update) 파티션을 정리하고 그 저장소를 해제한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[KeSrcuAllocate]]", "[[KeSrcuReadLock]]", "[[KeSrcuReadUnlock]]", "[[KeSrcuSynchronize]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kesrcufree"
---

## 공식 설명

> The KeSrcuFree routine performs cleanup of a Sleepable Read-Copy-Update (SRCU) partition and deallocates its storage.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | < DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Rcu` | in | A pointer to the SRCU instance that was previously allocated by KeSrcuAllocate. | [[KeSrcuAllocate]] |

## 출처

- Microsoft Learn: [KeSrcuFree](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kesrcufree)
