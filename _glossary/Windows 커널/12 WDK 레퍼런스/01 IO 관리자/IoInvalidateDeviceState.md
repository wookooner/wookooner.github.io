---
title: "IoInvalidateDeviceState"
ko: "장치 상태 무효화 알림"
kind: function
summary: "IoInvalidateDeviceState 루틴은 장치의 PnP 상태 일부가 변경되었음을 PnP 관리자에게 알린다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioinvalidatedevicestate"
---

## 공식 설명

> The IoInvalidateDeviceState routine notifies the PnP manager that some aspect of the PnP state of a device has changed.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `PhysicalDeviceObject` | in | Pointer to the PDO for the device. |  |

## 출처

- Microsoft Learn: [IoInvalidateDeviceState](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioinvalidatedevicestate)
