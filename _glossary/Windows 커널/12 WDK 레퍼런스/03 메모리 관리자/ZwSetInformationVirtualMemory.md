---
title: "ZwSetInformationVirtualMemory"
ko: "가상 메모리 정보 설정"
kind: function
summary: "ZwSetInformationVirtualMemory 루틴은 프로세스의 사용자 주소 공간에 있는 지정한 주소 범위 목록에 대해 작업을 수행한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Memory Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwsetinformationvirtualmemory"
---

## 공식 설명

> The ZwSetInformationVirtualMemory routine performs an operation on a specified list of address ranges in the user address space of a process.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 10, version 1511. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ProcessHandle` | in | Specifies an open handle for the process in the context of which the operation is to be performed. |  |
| `VmInformationClass` | in | Specifies the type of operation to perform. |  |
| `NumberOfEntries` | in | Number of entries in the array pointed to by the VirtualAddresses parameter. |  |
| `VirtualAddresses` | in | Pointer to an array of MEMORY_RANGE_ENTRY structures in which each entry specifies a virtual address range to be processed. |  |
| `VmInformation` | in | A pointer to a buffer that contains memory information. |  |
| `VmInformationLength` | in | The size of the buffer pointed to by VmInformation. |  |

## 반환값

ZwSetInformationVirtualMemory returns STATUS_SUCCESS on success, or the appropriate NTSTATUS error code on failure.

## 출처

- Microsoft Learn: [ZwSetInformationVirtualMemory](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwsetinformationvirtualmemory)
