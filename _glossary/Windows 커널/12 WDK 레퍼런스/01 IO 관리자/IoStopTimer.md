---
title: "IoStopTimer"
ko: "IoTimer 중지"
kind: function
summary: "wdm.h의 IoStopTimer 루틴은 지정한 장치 객체의 타이머를 비활성화하여 드라이버 제공 IoTimer 루틴이 호출되지 않도록 한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iostoptimer"
---

## 공식 설명

> The IoStopTimer routine in wdm.h disables the timer for a specified device object so the driver-supplied IoTimer routine is not called.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DeviceObject` | in | Pointer to the device object with which the IoTimer routine is associated. |  |

## 출처

- Microsoft Learn: [IoStopTimer](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iostoptimer)
