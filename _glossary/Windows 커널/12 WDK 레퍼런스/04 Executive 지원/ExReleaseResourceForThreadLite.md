---
title: "ExReleaseResourceForThreadLite"
ko: "스레드의 리소스 해제"
kind: function
summary: "ExReleaseResourceForThreadLite 루틴은 지정한 스레드의 입력 리소스를 해제한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
related: ["[[ExAcquireResourceExclusiveLite]]", "[[ExAcquireResourceSharedLite]]", "[[ExAcquireSharedStarveExclusive]]", "[[ExAcquireSharedWaitForExclusive]]", "[[PsGetCurrentThread]]", "[[ExInitializeResourceLite]]", "[[ExReinitializeResourceLite]]", "[[ExSetResourceOwnerPointerEx]]", "[[KeEnterCriticalRegion]]", "[[KeLeaveCriticalRegion]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exreleaseresourceforthreadlite"
---

## 공식 설명

> The ExReleaseResourceForThreadLite routine releases the input resource of the indicated thread.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Resource` | in, out | A pointer to the resource to release. |  |
| `ResourceThreadId` | in | Identifies the thread that originally acquired the resource. | [[ExSetResourceOwnerPointerEx]] |

## 출처

- Microsoft Learn: [ExReleaseResourceForThreadLite](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exreleaseresourceforthreadlite)
