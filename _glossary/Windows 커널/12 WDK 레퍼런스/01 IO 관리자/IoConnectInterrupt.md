---
title: "IoConnectInterrupt"
ko: "인터럽트 서비스 루틴 연결"
kind: function
summary: "IoConnectInterrupt 루틴은 장치가 지정한 프로세서 집합 중 어느 곳에서든 인터럽트할 때 호출되도록 장치 드라이버의 InterruptService 루틴(ISR)을 등록한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioconnectinterrupt"
---

## 공식 설명

> The IoConnectInterrupt routine registers a device driver's InterruptService routine (ISR), so that it will be called when a device interrupts on any of a specified set of processors.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `InterruptObject` | out | Pointer to the address of driver-supplied storage for a pointer to a set of interrupt objects. |  |
| `ServiceRoutine` | in | Pointer to the entry point for the driver-supplied InterruptService routine. |  |
| `ServiceContext` | in, optional | Pointer to the driver-determined context that will be supplied to the InterruptService routine when it is called. |  |
| `SpinLock` | in, optional | Pointer to an initialized spin lock, for which the driver supplies the storage, that will be used to synchronize access to driver-determined data shared by other driver routines. |  |
| `Vector` | in | Specifies the interrupt vector passed in the interrupt resource at the u.Interrupt.Vector member of CM_PARTIAL_RESOURCE_DESCRIPTOR. |  |
| `Irql` | in | Specifies the DIRQL passed in the interrupt resource at the u.Interrupt.Level member of CM_PARTIAL_RESOURCE_DESCRIPTOR. |  |
| `SynchronizeIrql` | in | Specifies the DIRQL at which the ISR will run. |  |
| `InterruptMode` | in | Specifies whether the device interrupt is LevelSensitive or Latched. |  |
| `ShareVector` | in | Specifies whether the interrupt vector is sharable. |  |
| `ProcessorEnableMask` | in | Specifies a KAFFINITY value representing the set of processors on which device interrupts can occur in this platform. |  |
| `FloatingSave` | in | Specifies whether to save the floating-point stack when the driver's device interrupts. |  |

## 반환값

IoConnectInterrupt can return one of the following NTSTATUS values: STATUS_SUCCESS STATUS_INVALID_PARAMETER: No processors were specified.

## 출처

- Microsoft Learn: [IoConnectInterrupt](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioconnectinterrupt)
