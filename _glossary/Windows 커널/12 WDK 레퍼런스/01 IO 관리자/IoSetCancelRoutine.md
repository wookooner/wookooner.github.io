---
title: "IoSetCancelRoutine"
ko: "취소 루틴 설정"
kind: function
summary: "IoSetCancelRoutine 루틴은 지정한 IRP가 취소될 때 호출될 드라이버 제공 Cancel 루틴을 설정한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[DRIVER_CANCEL]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iosetcancelroutine"
---

## 공식 설명

> The IoSetCancelRoutine routine sets up a driver-supplied Cancel routine to be called if a given IRP is canceled.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | DISPATCH_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Irp` | in | Pointer to the IRP being put into or removed from a cancelable state. |  |
| `CancelRoutine` | in | Specifies the entry point of the caller-supplied Cancel routine to be called if the specified IRP is canceled or is NULL if the given IRP is being removed from the cancelable state. | [[DRIVER_CANCEL]] |

## 반환값

IoSetCancelRoutine returns the previous value of *Irp*->CancelRoutine.

## 출처

- Microsoft Learn: [IoSetCancelRoutine](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iosetcancelroutine)
