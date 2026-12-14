---
title: "RtlStoreUlong"
ko: "ULONG 값 저장"
kind: function
summary: "RtlStoreUlong에 대해 알아본다."
defined_in: "wdm.h"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlstoreulong"
---

## 공식 설명

> Learn more about: RtlStoreUlong

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level (see Remarks) |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ADDRESS` | out | A pointer to a location in which to store the specified ULONG value. |  |
| `VALUE` | in | Specifies a ULONG value to be stored. |  |

## 출처

- Microsoft Learn: [RtlStoreUlong](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlstoreulong)
