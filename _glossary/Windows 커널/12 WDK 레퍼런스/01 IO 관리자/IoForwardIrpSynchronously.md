---
title: "IoForwardIrpSynchronously"
ko: "IRP 동기 전달"
kind: function
summary: "IoForwardIrpSynchronously 루틴은 지정한 드라이버로 IRP를 보내고 해당 드라이버가 IRP를 완료할 때까지 기다린다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioforwardirpsynchronously"
---

## 공식 설명

> The IoForwardIrpSynchronously routine sends an IRP to a specified driver and waits for that driver to complete the IRP.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows XP and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DeviceObject` | in | Specifies the device object of the driver to which the IRP is sent. |  |
| `Irp` | in | Specifies the IRP to send. |  |

## 반환값

IoForwardIrpSynchronously returns TRUE if the IRP is sent successfully.

## 출처

- Microsoft Learn: [IoForwardIrpSynchronously](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioforwardirpsynchronously)
