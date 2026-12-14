---
title: "ExAllocatePoolUninitialized"
ko: "풀 할당(미초기화)"
kind: function
summary: "이 루틴은 ExAllocatePoolWithTag의 래퍼이자 대체 옵션이다."
defined_in: "wdm.h"
decl: wdm
module: "[[Memory Manager]]"
related: ["[[ExAllocatePoolZero]]", "[[ExAllocatePoolWithTag]]", "[[ExAllocatePool2]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exallocatepooluninitialized"
---

## 공식 설명

> This routine is a wrapper and replacement option for ExAllocatePoolWithTag.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL (see Remarks section) |
| 최소 지원 | Requires WDK for Windows 10, version 2004. Targets Windows 7 and later versions of the Windows operating system. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `PoolType` |  |  |  |
| `NumberOfBytes` |  |  |  |
| `Tag` |  |  |  |

## 출처

- Microsoft Learn: [ExAllocatePoolUninitialized](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exallocatepooluninitialized)
