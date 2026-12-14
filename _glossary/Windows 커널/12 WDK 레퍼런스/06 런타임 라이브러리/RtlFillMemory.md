---
title: "RtlFillMemory"
ko: "메모리 채우기"
kind: function
summary: "RtlFillMemory 루틴은 메모리 블록을 지정한 채움 값으로 채운다."
defined_in: "wdm.h · Kernel32.dll (user mode); NtosKrnl.exe (kernel mode)"
decl: wdm
module: "[[Run-Time Library]]"
related: ["[[RtlZeroMemory]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlfillmemory"
---

## 공식 설명

> The RtlFillMemory routine fills a block of memory with the specified fill value.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level (see Remarks section) |
| 라이브러리 | NtDll.lib (user mode); NtosKrnl.lib (kernel mode) · Kernel32.dll (user mode); NtosKrnl.exe (kernel mode) |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Destination` | out | A pointer to the block of memory to be filled. |  |
| `Length` | in | The number of bytes in the block of memory to be filled. |  |
| `Fill` | in | The value to fill the destination memory block with. |  |

## 출처

- Microsoft Learn: [RtlFillMemory](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlfillmemory)
