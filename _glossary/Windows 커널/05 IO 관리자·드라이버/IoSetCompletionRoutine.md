---
title: "IoSetCompletionRoutine"
ko: "완료 루틴 설정"
kind: "function"
aliases: ["IoSetCompletionRoutine"]
summary: "다음 I/O 스택 위치에 완료 콜백을 설치한다. 아래 드라이버가 IRP를 완료하면 이 콜백이 불린다."
defined_in: "WDM I/O 관리자"
related: ["[[IO_STACK_LOCATION]]", "[[IO_STACK_LOCATION.CompletionRoutine]]", "[[IoCompleteRequest]]", "[[IoCopyCurrentIrpStackLocationToNext]]", "[[Use-after-free]]"]
status: "draft"
decl: wdm
---

## 어떻게 쓰이나

- `IoSetCompletionRoutine(Irp, MyComplete, context, InvokeOnSuccess, InvokeOnError, InvokeOnCancel);`
- "다음" 스택 위치의 `CompletionRoutine`/`Context`를 채우고, 호출 조건 플래그(`SL_INVOKE_ON_*`)를 `Control`에 세운다.
- 완료 루틴을 걸려면 칸을 통과시키면 안 되고 복사해 넘겨야 한다 → 먼저 [[IoCopyCurrentIrpStackLocationToNext]].

## 헷갈리는 점

- 완료 루틴은 **임의 스레드 문맥 · ≤ DISPATCH_LEVEL**에서 돌 수 있다. 페이지 가능 메모리 접근·블로킹 금지.
- 완료 루틴이 `STATUS_MORE_PROCESSING_REQUIRED`를 돌려주면 완료가 중단된다(IRP 소유권을 가져옴).
- `Context`가 가리키는 메모리는 완료 루틴이 끝날 때까지 살아 있어야 한다. 먼저 해제하면 [[Use-after-free]].

## 확인 방법

- [IoSetCompletionRoutine (wdm.h)](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iosetcompletionroutine)

## 공식 레퍼런스 (Microsoft Learn)

> The IoSetCompletionRoutine routine registers an IoCompletion routine, which will be called when the next-lower-level driver has completed the requested operation for the given IRP.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |

### 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Irp` | in | Pointer to the IRP that the driver is processing. | [[IRP]] |
| `CompletionRoutine` | in, optional | Specifies the entry point for the driver-supplied IoCompletion routine, which is called when the next-lower driver completes the packet. | [[IO_COMPLETION_ROUTINE]] |
| `Context` | in, optional | Pointer to a driver-determined context to pass to the IoCompletion routine. | [[IO_COMPLETION_ROUTINE]] |
| `InvokeOnSuccess` | in | Specifies whether the completion routine is called if the IRP is completed with a success status value in the IRP's IO_STATUS_BLOCK structure, based on results of the NT_SUCCESS macro (see Using NTSTATUS values). | [[IO_STATUS_BLOCK]], [[NTSTATUS]] |
| `InvokeOnError` | in | Specifies whether the completion routine is called if the IRP is completed with a nonsuccess status value in the IRP's IO_STATUS_BLOCK structure. | [[IO_STATUS_BLOCK]] |
| `InvokeOnCancel` | in | Specifies whether the completion routine is called if a driver or the kernel has called IoCancelIrp to cancel the IRP. | [[IoCancelIrp]] |

### 출처

- Microsoft Learn: [IoSetCompletionRoutine](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iosetcompletionroutine)
