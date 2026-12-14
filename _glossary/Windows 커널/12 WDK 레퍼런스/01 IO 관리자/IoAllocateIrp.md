---
title: "IoAllocateIrp"
ko: "IRP 할당"
kind: function
summary: "IoAllocateIrp 루틴은 호출자 아래에 계층화된 각 드라이버와 선택적으로 호출자를 위한 I/O 스택 위치의 수를 받아 IRP를 할당한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[IO_STACK_LOCATION]]", "[[IRP]]", "[[IoAllocateIrpEx]]", "[[IoBuildAsynchronousFsdRequest]]", "[[IoBuildDeviceIoControlRequest]]", "[[IoBuildSynchronousFsdRequest]]", "[[IoMakeAssociatedIrp]]", "[[IoReuseIrp]]", "[[IoSetCompletionRoutine]]", "[[IO_COMPLETION_ROUTINE]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioallocateirp"
---

## 공식 설명

> The IoAllocateIrp routine allocates an IRP, given the number of I/O stack locations for each driver layered under the caller, and, optionally, for the caller.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `StackSize` | in | Specifies the number of I/O stack locations to be allocated for the IRP. |  |
| `ChargeQuota` | in | Setting this to TRUE causes the memory allocated for the IRP to be charged against the quota for the current process. |  |

## 반환값

IoAllocateIrp returns a pointer to an IRP, which was allocated from nonpaged system space, or NULL if an IRP could not be allocated.

## 출처

- Microsoft Learn: [IoAllocateIrp](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioallocateirp)
