---
title: "ZwFlushVirtualMemory"
ko: "가상 메모리 플러시"
kind: function
summary: "ZwFlushVirtualMemory 루틴은 지정한 프로세스의 가상 주소 공간에서 데이터 파일에 매핑된 주소 범위가 수정된 경우 이를 데이터 파일로 다시 기록한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Memory Manager]]"
related: ["[[ZwAllocateVirtualMemory]]", "[[IO_STATUS_BLOCK]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwflushvirtualmemory"
---

## 공식 설명

> The ZwFlushVirtualMemory routine flushes a range of virtual addresses within the virtual address space of a specified process which map to a data file back out to the data file if they have been modified.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows XP |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ProcessHandle` | in | An open handle for the process in whose context the pages to be flushed reside. |  |
| `BaseAddress` | in, out | A pointer to the base address of the virtual address range. |  |
| `RegionSize` | in, out | The size, in bytes, of the virtual address range. |  |
| `IoStatus` | out | A pointer to an IO_STATUS_BLOCK structure. | [[IO_STATUS_BLOCK]] |

## 반환값

ZwFlushVirtualMemory returns either STATUS_SUCCESS or an error status code.

## 출처

- Microsoft Learn: [ZwFlushVirtualMemory](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwflushvirtualmemory)
