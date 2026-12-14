---
title: "RtlCompareDeviceMemory"
ko: "장치 메모리 블록 비교"
kind: function
summary: "두 장치 메모리 블록을 비교하여 첫 번째 차이가 나타날 때까지 일치하는 바이트 수를 반환한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Run-Time Library]]"
related: ["[[RtlCompareMemory]]", "[[RtlFillVolatileMemory]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlcomparedevicememory"
---

## 공식 설명

> Compares two blocks of device memory and returns the number of bytes that match until the first difference.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 라이브러리 | volatileaccessk.lib (Kernel mode), volatileaccessu.lib (User mode) |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Source1` | in | A pointer to the first block of memory to compare. |  |
| `Source2` | in | A pointer to the second block of memory to compare. |  |
| `Length` | in | The number of bytes to compare. |  |

## 반환값

RtlCompareDeviceMemory returns the number of bytes in the two blocks that match.

## 출처

- Microsoft Learn: [RtlCompareDeviceMemory](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlcomparedevicememory)
