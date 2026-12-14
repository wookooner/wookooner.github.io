---
title: "KeFlushIoBuffers"
ko: "MDL 영역 캐시 플러시"
kind: function
summary: "KeFlushIoBuffers 루틴은 MDL이 설명하는 메모리 영역을 모든 프로세서의 캐시에서 플러시한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keflushiobuffers"
---

## 공식 설명

> The KeFlushIoBuffers routine flushes the memory region described by an MDL from caches of all processors.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Mdl` | in | A pointer to an MDL that describes the range for the I/O buffer. |  |
| `ReadOperation` | in | Specifies TRUE if the flush is being performed for a read operation, and FALSE for a write operation. |  |
| `DmaOperation` | in | Specifies TRUE for a DMA transfer, FALSE for PIO. |  |

## 출처

- Microsoft Learn: [KeFlushIoBuffers](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keflushiobuffers)
