---
title: "RtlEqualMemory"
ko: "메모리 동일 여부 비교"
kind: function
summary: "RtlEqualMemory 루틴은 두 메모리 블록을 비교하여 지정한 바이트 수가 동일한지 판단한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Run-Time Library]]"
related: ["[[RtlCompareMemory]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlequalmemory"
---

## 공식 설명

> The RtlEqualMemory routine compares two blocks of memory to determine whether the specified number of bytes are identical.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level (see Remarks section) |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Destination` |  |  |  |
| `Source` |  |  |  |
| `Length` |  |  |  |

## 반환값

RtlEqualMemory returns TRUE if Source1 and Source2 are equivalent; otherwise, it returns FALSE.

## 출처

- Microsoft Learn: [RtlEqualMemory](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlequalmemory)
