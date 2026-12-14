---
title: "MmCopyMemory"
ko: "메모리 범위 복사"
kind: function
summary: "MmCopyMemory 루틴은 지정한 가상 또는 물리 메모리 범위를 호출자가 제공한 버퍼로 복사한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Memory Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-mmcopymemory"
---

## 공식 설명

> The MmCopyMemory routine copies the specified range of virtual or physical memory into the caller-supplied buffer.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | Ntoskrnl.lib |
| 최소 지원 | Available starting with Windows 8.1. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `TargetAddress` | in | A pointer to a caller-supplied buffer. |  |
| `SourceAddress` | in | An MM_COPY_ADDRESS structure, passed by value, that contains either the virtual address or the physical address of the data to be copied to the buffer pointed to by *TargetAddress*. |  |
| `NumberOfBytes` | in | The number of bytes to copy from *SourceAddress* to *TargetAddress*. |  |
| `Flags` | in | Flags that indicate whether *SourceAddress* is a virtual address or a physical address. |  |
| `NumberOfBytesTransferred` | out | A pointer to a location to which the routine writes the number of bytes successfully copied from the *SourceAddress* location to the buffer at *TargetAddress*. |  |

## 반환값

MmCopyMemory returns STATUS_SUCCESS if the entire range has been copied successfully.

## 출처

- Microsoft Learn: [MmCopyMemory](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-mmcopymemory)
