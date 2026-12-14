---
title: "IoAllocateController"
ko: "컨트롤러 객체 할당 요청"
kind: function
summary: "IoAllocateController 루틴은 지정한 컨트롤러 객체가 나타내는 장치 컨트롤러가 대상 장치 객체에 대한 I/O 작업을 수행할 수 있게 되는 즉시 드라이버가 제공한 ControllerControl 루틴의 호출을 설정한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[I/O Manager]]"
related: ["[[IoCreateController]]", "[[IoDeleteController]]", "[[IoFreeController]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioallocatecontroller"
---

## 공식 설명

> The IoAllocateController routine sets up the call to a driver-supplied ControllerControl routine as soon as the device controller, represented by the given controller object, is available to carry out an I/O operation for the target device, represented by the given device object.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ControllerObject` | in | Pointer to a driver-created controller object, usually representing a physical controller to be allocated for an I/O operation on an attached device. |  |
| `DeviceObject` | in | Pointer to the device object, representing the target device of the current IRP. |  |
| `ExecutionRoutine` | in | Pointer to the driver-supplied ControllerControl routine. |  |
| `Context` | in, optional | Pointer to a driver-determined context, passed to the driver's *ControllerControl* routine when it is called. |  |

## 출처

- Microsoft Learn: [IoAllocateController](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioallocatecontroller)
