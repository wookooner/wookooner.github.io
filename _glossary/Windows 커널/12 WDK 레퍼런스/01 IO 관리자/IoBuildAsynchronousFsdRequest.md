---
title: "IoBuildAsynchronousFsdRequest"
ko: "비동기 FSD 요청 IRP 생성"
kind: function
summary: "IoBuildAsynchronousFsdRequest 루틴은 하위 드라이버로 보낼 IRP를 할당하고 설정한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[IO_STACK_LOCATION]]", "[[IRP]]", "[[IoAllocateIrp]]", "[[IoBuildDeviceIoControlRequest]]", "[[IoBuildSynchronousFsdRequest]]", "[[IoCallDriver]]", "[[IoFreeMdl]]", "[[IoMakeAssociatedIrp]]", "[[IoSetCompletionRoutine]]", "[[IoSetHardErrorOrVerifyDevice]]", "[[MmUnlockPages]]", "[[ObDereferenceObjectWithTag]]", "[[ObReferenceObjectByPointerWithTag]]", "[[PsGetCurrentThread]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iobuildasynchronousfsdrequest"
---

## 공식 설명

> The IoBuildAsynchronousFsdRequest routine allocates and sets up an IRP to be sent to lower-level drivers.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `MajorFunction` | in | The major function code to be set in the IRP. |  |
| `DeviceObject` | in | A pointer to the next-lower driver's device object. |  |
| `Buffer` | in, out | A pointer to a buffer into which data is read or from which data is written. |  |
| `Length` | in, optional | The length, in bytes, of the buffer pointed to by *Buffer*. |  |
| `StartingOffset` | in, optional | A pointer to the starting offset on the input/output media. |  |
| `IoStatusBlock` | in, optional | A pointer to the address of an I/O status block in which the to-be-called drivers return final status about the requested operation. |  |

## 반환값

IoBuildAsynchronousFsdRequest returns a pointer to an IRP, or a NULL pointer if the IRP cannot be allocated.

## 출처

- Microsoft Learn: [IoBuildAsynchronousFsdRequest](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iobuildasynchronousfsdrequest)
