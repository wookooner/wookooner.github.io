---
title: "IoAllocateIrpEx"
ko: "IRP 할당(Ex)"
kind: function
summary: "IoAllocateIrpEx는 I/O 요청 패킷(IRP)을 할당한다."
defined_in: "wdm.h · ntoskrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[IO_STACK_LOCATION]]", "[[IRP]]", "[[IoAllocateIrp]]", "[[IoBuildAsynchronousFsdRequest]]", "[[IoBuildDeviceIoControlRequest]]", "[[IO_COMPLETION_ROUTINE]]", "[[IoBuildSynchronousFsdRequest]]", "[[IoMakeAssociatedIrp]]", "[[IoReuseIrp]]", "[[IoSetCompletionRoutine]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioallocateirpex"
---

## 공식 설명

> IoAllocateIrpEx allocates an I/O request packet (IRP) from

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | ntoskrnl.lib · ntoskrnl.exe |
| 최소 지원 | Available starting Windows 10 (version 1507) |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DeviceObject` |  |  |  |
| `StackSize` |  |  |  |
| `ChargeQuota` |  |  |  |

## 반환값

IoAllocateIrpEx returns a pointer to the allocated and initialized IRP, or NULL if an IRP could not be allocated.

## 출처

- Microsoft Learn: [IoAllocateIrpEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioallocateirpex)
