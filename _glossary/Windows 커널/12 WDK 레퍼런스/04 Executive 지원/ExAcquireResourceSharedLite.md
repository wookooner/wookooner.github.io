---
title: "ExAcquireResourceSharedLite"
ko: "리소스 공유 획득"
kind: function
summary: "ExAcquireResourceSharedLite 루틴은 호출 스레드가 공유 방식으로 접근하도록 지정한 리소스를 획득한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
related: ["[[ExAcquireResourceExclusiveLite]]", "[[ExAcquireSharedStarveExclusive]]", "[[ExAcquireSharedWaitForExclusive]]", "[[ExConvertExclusiveToSharedLite]]", "[[ExGetExclusiveWaiterCount]]", "[[ExGetSharedWaiterCount]]", "[[ExInitializeResourceLite]]", "[[ExIsResourceAcquiredSharedLite]]", "[[ExReinitializeResourceLite]]", "[[ExReleaseResourceForThreadLite]]", "[[KeEnterCriticalRegion]]", "[[KeLeaveCriticalRegion]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exacquireresourcesharedlite"
---

## 공식 설명

> The ExAcquireResourceSharedLite routine acquires the given resource for shared access by the calling thread.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Resource` | in, out | A pointer to the resource to acquire. |  |
| `Wait` | in | Specifies the routine's behavior whenever the resource cannot be acquired immediately. |  |

## 반환값

The caller can release the resource by calling either ExReleaseResourceLite or ExReleaseResourceForThreadLite.

## 출처

- Microsoft Learn: [ExAcquireResourceSharedLite](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exacquireresourcesharedlite)
