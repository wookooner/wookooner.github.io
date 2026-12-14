---
title: "IoSetCompletionRoutineEx"
ko: "완료 루틴 설정(Ex)"
kind: function
summary: "IoSetCompletionRoutineEx 루틴은 다음 하위 드라이버가 해당 IRP에 대해 요청된 작업을 완료했을 때 호출되는 IoCompletion 루틴을 등록한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[IO_STACK_LOCATION]]", "[[IRP]]", "[[IoAllocateIrp]]", "[[IoBuildAsynchronousFsdRequest]]", "[[IoBuildPartialMdl]]", "[[IO_COMPLETION_ROUTINE]]", "[[IoSetCompletionRoutine]]", "[[IoCallDriver]]", "[[IO_STATUS_BLOCK]]", "[[IoCancelIrp]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iosetcompletionroutineex"
---

## 공식 설명

> The IoSetCompletionRoutineEx routine registers an IoCompletion routine, which is called when the next-lower-level driver has completed the requested operation for the given IRP.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DeviceObject` | in | Pointer to the driver's device object. |  |
| `Irp` | in | Pointer to the IRP that the driver is processing. | [[IRP]] |
| `CompletionRoutine` | in | Specifies the entry point for the driver-supplied IoCompletion routine, which is called when the next-lower driver completes the packet. | [[IO_COMPLETION_ROUTINE]] |
| `Context` | in, optional | Pointer to a driver-determined context to pass to the *IoCompletion* routine. |  |
| `InvokeOnSuccess` | in | Specifies whether the completion routine is called if the IRP is completed with a success status value in the IRP's IO_STATUS_BLOCK structure, based on results of the NT_SUCCESS macro (see Using NTSTATUS values). | [[IO_STATUS_BLOCK]] |
| `InvokeOnError` | in | Specifies whether the completion routine is called if the IRP is completed with a nonsuccess status value in the IRP's IO_STATUS_BLOCK structure. | [[IO_STATUS_BLOCK]] |
| `InvokeOnCancel` | in | Specifies whether the completion routine is called if a driver or the kernel has called IoCancelIrp to cancel the IRP. | [[IoCancelIrp]] |

## 반환값

This routine returns STATUS_SUCCESS on success, or STATUS_INSUFFICIENT_RESOURCES if insufficient memory is available for the operation.

## 출처

- Microsoft Learn: [IoSetCompletionRoutineEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iosetcompletionroutineex)
