---
title: "RtlRetrieveUlong"
ko: "ULONG 값 읽기"
kind: function
summary: "RtlRetrieveUlong에 대해 알아본다."
defined_in: "wdm.h"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlretrieveulong"
---

## 공식 설명

> Learn more about: RtlRetrieveUlong

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | See Remarks |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DEST_ADDRESS` | out | Pointer to a ULONG-aligned location in which to store the ULONG value. |  |
| `SRC_ADDRESS` | in | Pointer to a location from which to retrieve the ULONG value. |  |

## 출처

- Microsoft Learn: [RtlRetrieveUlong](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlretrieveulong)
