---
title: "KDEFERRED_ROUTINE"
ko: "지연 DPC 루틴"
kind: function
summary: "이 콜백 루틴은 InterruptService가 반환된 후 스레드 DPC의 작업을 수행하며, CustomDpc, CustomThreadedDpc, CustomTimerDpc 루틴의 형식으로 I/O 서비스 마무리, 스레드 DPC 동작, 타이머 간격 만료 후 실행을 담당한다."
defined_in: "각 드라이버가 구현 (프로토타입: wdm.h)"
decl: driver_impl
module: "[[ntoskrnl.exe]]"
related: ["[[KeInsertQueueDpc]]", "[[KeSetTimer]]", "[[KeSetTimerEx]]", "[[KeInitializeDpc]]", "[[IO_DPC_ROUTINE]]", "[[KSERVICE_ROUTINE]]", "[[DRIVER_STARTIO]]", "[[IoStartNextPacket]]", "[[IoCompleteRequest]]", "[[KeInitializeThreadedDpc]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-kdeferred_routine"
---

## 공식 설명

> The callback routine performs actions, after an InterruptService returns, of a threaded DPC, The CustomDpc routine finishes the servicing of an I/O operation, after an InterruptService routine returns.The CustomThreadedDpc routine performs the action of a threaded DPC. The system executes this routine when the threaded DPC runs.The CustomTimerDpc routine executes after a timer object's time interval expires.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Called at DISPATCH_LEVEL. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Dpc` | in | Caller-supplied pointer to a KDPC structure, which represents the DPC object that is associated with this callback routine. |  |
| `DeferredContext` | in, optional | For *CustomDpc*, a caller-supplied pointer to driver-defined context information that was specified in a previous call to KeInitializeDpc. | [[KeInitializeDpc]], [[KeInitializeThreadedDpc]] |
| `SystemArgument1` | in, optional | Caller-supplied pointer to driver-supplied information that was specified in a previous call to KeInsertQueueDpc. | [[KeInsertQueueDpc]] |
| `SystemArgument2` | in, optional | Specifies driver-defined context information. | [[KeInsertQueueDpc]] |

## 출처

- Microsoft Learn: [KDEFERRED_ROUTINE](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-kdeferred_routine)
