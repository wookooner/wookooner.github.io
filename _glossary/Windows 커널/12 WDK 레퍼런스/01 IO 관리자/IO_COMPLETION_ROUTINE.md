---
title: "IO_COMPLETION_ROUTINE"
ko: "IoCompletion 루틴"
kind: function
summary: "IoCompletion 루틴은 I/O 작업의 처리를 완료한다."
defined_in: "각 드라이버가 구현 (프로토타입: wdm.h)"
decl: driver_impl
module: "[[I/O Manager]]"
related: ["[[IoSetCompletionRoutine]]", "[[IoSetCompletionRoutineEx]]", "[[IoCompleteRequest]]", "[[DEVICE_OBJECT]]", "[[DRIVER_ADD_DEVICE]]", "[[IRP]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-io_completion_routine"
---

## 공식 설명

> The IoCompletion routine completes the processing of I/O operations.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Called at IRQL <= DISPATCH_LEVEL (see Remarks section). |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DeviceObject` | in | Caller-supplied pointer to a DEVICE_OBJECT structure. | [[DEVICE_OBJECT]], [[DRIVER_ADD_DEVICE]] |
| `Irp` | in | Caller-supplied pointer to an IRP structure that describes the I/O operation. | [[IRP]] |
| `Context` | in, optional | Caller-supplied pointer to driver-specific context information, previously supplied when calling IoSetCompletionRoutine or IoSetCompletionRoutineEx. | [[IoSetCompletionRoutine]], [[IoSetCompletionRoutineEx]] |

## 반환값

If the *IoCompletion* routine determines that additional processing is required for the IRP, it must return STATUS_MORE_PROCESSING_REQUIRED.

## 출처

- Microsoft Learn: [IO_COMPLETION_ROUTINE](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-io_completion_routine)
