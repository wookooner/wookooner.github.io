---
title: "IoAllocateWorkItem"
ko: "작업 항목 할당"
kind: function
summary: "IoAllocateWorkItem 루틴은 작업 항목을 할당한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioallocateworkitem"
---

## 공식 설명

> The IoAllocateWorkItem routine allocates a work item.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows 2000 and later versions of the Windows operating system, and in Windows Me. This routine is not available in Windows 98. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DeviceObject` | in | Pointer to the caller's driver object or to one of the caller's device objects. |  |

## 반환값

IoAllocateWorkItem returns a pointer to the allocated IO_WORKITEM structure.

## 출처

- Microsoft Learn: [IoAllocateWorkItem](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioallocateworkitem)
