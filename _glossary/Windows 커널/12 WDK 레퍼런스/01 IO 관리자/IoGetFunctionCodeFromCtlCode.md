---
title: "IoGetFunctionCodeFromCtlCode"
ko: "IOCTL에서 함수 코드 추출"
kind: function
summary: "IoGetFunctionCodeFromCtlCode 매크로는 I/O 제어 코드에 포함된 함수 코드의 값을 반환한다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetfunctioncodefromctlcode"
---

## 공식 설명

> The IoGetFunctionCodeFromCtlCode macro returns the value of the function code contained in an I/O control code.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ControlCode` | in | The IOCTL_XXX (or FSCTL_XXX) value, which can be obtained from the driver's I/O stack location of the IRP at Parameters.DeviceIoControl.IoControlCode. |  |

## 출처

- Microsoft Learn: [IoGetFunctionCodeFromCtlCode](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetfunctioncodefromctlcode)
