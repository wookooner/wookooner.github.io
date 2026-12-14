---
title: "RtlEqualDeviceMemory"
ko: "장치 메모리 동일 여부 비교"
kind: function
summary: "RtlEqualDeviceMemory 루틴은 두 장치 메모리 블록을 비교하여 지정한 바이트 수가 동일한지 판단한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Run-Time Library]]"
related: ["[[RtlEqualMemory]]", "[[RtlCompareDeviceMemory]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlequaldevicememory"
---

## 공식 설명

> The RtlEqualDeviceMemory routine compares two blocks of device memory to determine whether the specified number of bytes are identical.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level (see Remarks section) |
| 라이브러리 | volatileaccessk.lib (Kernel mode), volatileaccessu.lib (User mode) |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Source1` | in | A pointer to a caller-allocated block of device memory to compare. |  |
| `Source2` | in | A pointer to a caller-allocated block of device memory that is compared to the block of memory to which Source1 points. |  |
| `Length` | in | Specifies the number of bytes to be compared. |  |

## 반환값

RtlEqualDeviceMemory returns TRUE if Source1 and Source2 are equivalent; otherwise, it returns FALSE.

## 출처

- Microsoft Learn: [RtlEqualDeviceMemory](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlequaldevicememory)
