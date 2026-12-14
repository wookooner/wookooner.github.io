---
title: "MmFreeContiguousMemorySpecifyCache"
ko: "캐시 지정 연속 메모리 해제"
kind: function
summary: "MmFreeContiguousMemorySpecifyCache 루틴이 MmAllocateContiguousMemorySpecifyCacheXxx 루틴으로 할당한 버퍼를 해제하는 방법을 알아본다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Memory Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmfreecontiguousmemoryspecifycache"
---

## 공식 설명

> Learn how the MmFreeContiguousMemorySpecifyCache routine frees a buffer that was allocated by an MmAllocateContiguousMemorySpecifyCacheXxx routine.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `BaseAddress` | in | Specifies the base address of the buffer to be freed. |  |
| `NumberOfBytes` | in | Specifies the size in bytes of the buffer to be freed. |  |
| `CacheType` | in | Specifies the cache type of the buffer to be freed. |  |

## 출처

- Microsoft Learn: [MmFreeContiguousMemorySpecifyCache](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmfreecontiguousmemoryspecifycache)
