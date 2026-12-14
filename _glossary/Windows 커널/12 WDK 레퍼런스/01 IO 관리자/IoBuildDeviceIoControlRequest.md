---
title: "IoBuildDeviceIoControlRequest"
ko: "장치 IOCTL 요청 IRP 생성"
kind: function
summary: "IoBuildDeviceIoControlRequest 루틴은 동기식으로 처리되는 장치 제어 요청을 위한 IRP를 할당하고 설정한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iobuilddeviceiocontrolrequest"
---

## 공식 설명

> The IoBuildDeviceIoControlRequest routine allocates and sets up an IRP for a synchronously processed device control request.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `IoControlCode` | in | Supplies the I/O control code (IOCTL) to be used in the request. |  |
| `DeviceObject` | in | Supplies a pointer to the DEVICE_OBJECT structure for the next-lower driver's device object, which represents the target device. |  |
| `InputBuffer` | in, optional | Supplies a pointer to an input buffer to be passed to the lower driver, or NULL if the request does not pass input data to lower drivers. |  |
| `InputBufferLength` | in | Supplies the length, in bytes, of the input buffer. |  |
| `OutputBuffer` | out, optional | Supplies a pointer to an output buffer in which the lower driver is to return data, or NULL if the request does not require lower drivers to return data. |  |
| `OutputBufferLength` | in | Supplies the length, in bytes, of the output buffer. |  |
| `InternalDeviceIoControl` | in | If TRUE, the routine sets the IRP's major function code to IRP_MJ_INTERNAL_DEVICE_CONTROL. |  |
| `Event` | in, optional | Supplies a pointer to a caller-allocated and initialized event object. |  |
| `IoStatusBlock` | out | Specifies an I/O status block to be set when the request is completed by lower drivers. |  |

## 반환값

If the operation succeeds, IoBuildDeviceIoControlRequest returns a pointer to an IRP, with the next-lower driver's I/O stack location set up from the supplied parameters.

## 출처

- Microsoft Learn: [IoBuildDeviceIoControlRequest](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iobuilddeviceiocontrolrequest)
