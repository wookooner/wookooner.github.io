---
title: "ExReleaseResourceAndLeaveCriticalRegion"
ko: "리소스 해제 및 임계 영역 이탈"
kind: function
summary: "ExReleaseResourceAndLeaveCriticalRegion 루틴에 대해 더 알아보는 항목이다."
defined_in: "wdm.h"
decl: wdm
module: "[[Executive Support]]"
related: ["[[ExEnterCriticalRegionAndAcquireResourceExclusive]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exreleaseresourceandleavecriticalregion"
---

## 공식 설명

> Learn more about the ExReleaseResourceAndLeaveCriticalRegion routine.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 최소 지원 | Windows Vista |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Resource` | in, out |  |  |

## 출처

- Microsoft Learn: [ExReleaseResourceAndLeaveCriticalRegion](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exreleaseresourceandleavecriticalregion)
