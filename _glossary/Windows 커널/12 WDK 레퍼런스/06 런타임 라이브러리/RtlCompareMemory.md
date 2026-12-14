---
title: "RtlCompareMemory"
ko: "메모리 블록 비교"
kind: function
summary: "RtlCompareMemory 루틴은 두 메모리 블록을 비교하여 첫 번째 차이가 나타날 때까지 일치하는 바이트 수를 반환한다."
defined_in: "wdm.h · NtDll.dll (user mode); Kernel32.dll (user mode); NtosKrnl.exe (kernel mode)"
decl: wdm
module: "[[Run-Time Library]]"
related: ["[[RtlCompareDeviceMemory]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlcomparememory"
---

## 공식 설명

> The RtlCompareMemory routine compares two blocks of memory and returns the number of bytes that match until the first difference.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level (see Remarks section) |
| 라이브러리 | NtosKrnl.lib; OneCoreUAP.lib on Windows 10 · NtDll.dll (user mode); Kernel32.dll (user mode); NtosKrnl.exe (kernel mode) |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Source1` | in | A pointer to the first block of memory. |  |
| `Source2` | in | A pointer to the second block of memory. |  |
| `Length` | in | The number of bytes to compare. |  |

## 반환값

RtlCompareMemory returns the number of bytes in the two blocks that match.

## 출처

- Microsoft Learn: [RtlCompareMemory](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlcomparememory)
