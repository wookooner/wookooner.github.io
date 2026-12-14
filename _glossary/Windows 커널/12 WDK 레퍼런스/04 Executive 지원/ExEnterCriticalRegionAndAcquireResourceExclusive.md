---
title: "ExEnterCriticalRegionAndAcquireResourceExclusive"
ko: "임계 영역 진입 및 배타 획득"
kind: function
summary: "ExEnterCriticalRegionAndAcquireResourceExclusive 루틴에 대해 더 알아보는 항목이다."
defined_in: "wdm.h"
decl: wdm
module: "[[Executive Support]]"
related: ["[[ExAcquireResourceExclusiveLite]]", "[[ExInitializeResourceLite]]", "[[ExReinitializeResourceLite]]", "[[ExReleaseResourceLite]]", "[[ExReleaseResourceAndLeaveCriticalRegion]]", "[[KeEnterCriticalRegion]]", "[[KeLeaveCriticalRegion]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exentercriticalregionandacquireresourceexclusive"
---

## 공식 설명

> Learn more about the ExEnterCriticalRegionAndAcquireResourceExclusive routine.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 최소 지원 | Windows Vista |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Resource` | in, out |  |  |

## 반환값

A pointer to an opaque system structure.

## 출처

- Microsoft Learn: [ExEnterCriticalRegionAndAcquireResourceExclusive](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exentercriticalregionandacquireresourceexclusive)
