---
title: "IoBuildSynchronousFsdRequest"
ko: "동기 FSD 요청 IRP 생성"
kind: function
summary: "IoBuildSynchronousFsdRequest 루틴은 동기식으로 처리되는 I/O 요청을 위한 IRP를 할당하고 설정한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iobuildsynchronousfsdrequest"
---

## 공식 설명

> The IoBuildSynchronousFsdRequest routine allocates and sets up an IRP for a synchronously processed I/O request.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `MajorFunction` | in | The major function code for the IRP. |  |
| `DeviceObject` | in | A pointer to the DEVICE_OBJECT structure for the next-lower driver's device object, which represents the target device. |  |
| `Buffer` | in, out | A pointer to a data buffer. |  |
| `Length` | in, optional | The length, in bytes, of the buffer pointed to by Buffer. |  |
| `StartingOffset` | in, optional | A pointer to the offset on the disk, for read and write requests. |  |
| `Event` | in | A pointer to a caller-allocated and initialized event object. |  |
| `IoStatusBlock` | out | A pointer to a location that receives the I/O status block that is set when the IRP is completed by a lower-level driver. |  |

## 반환값

If the operation succeeds, IoBuildSynchronousFsdRequest returns a pointer to an initialized IRP structure, with the next-lower driver's I/O stack location set up from the supplied parameters.

## 출처

- Microsoft Learn: [IoBuildSynchronousFsdRequest](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iobuildsynchronousfsdrequest)
