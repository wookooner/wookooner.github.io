---
title: "ExInitializeResourceLite"
ko: "리소스 초기화"
kind: function
summary: "ExInitializeResourceLite 루틴은 리소스 변수를 초기화한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
related: ["[[ExAcquireResourceExclusiveLite]]", "[[ExAcquireResourceSharedLite]]", "[[ExAcquireSharedStarveExclusive]]", "[[ExAcquireSharedWaitForExclusive]]", "[[ExConvertExclusiveToSharedLite]]", "[[ExDeleteResourceLite]]", "[[ExIsResourceAcquiredExclusiveLite]]", "[[ExIsResourceAcquiredSharedLite]]", "[[ExReinitializeResourceLite]]", "[[ExReleaseResourceForThreadLite]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exinitializeresourcelite"
---

## 공식 설명

> The ExInitializeResourceLite routine initializes a resource variable.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Resource` | out | A pointer to the caller-supplied storage, which must be at least sizeof(ERESOURCE), for the resource variable being initialized. |  |

## 반환값

ExInitializeResourceLite returns STATUS_SUCCESS.

## 출처

- Microsoft Learn: [ExInitializeResourceLite](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exinitializeresourcelite)
