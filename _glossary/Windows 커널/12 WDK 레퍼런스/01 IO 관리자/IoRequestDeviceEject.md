---
title: "IoRequestDeviceEject"
ko: "장치 꺼내기 요청"
kind: function
summary: "IoRequestDeviceEject 루틴은 장치 꺼내기 버튼이 눌렸음을 PnP 관리자에게 알린다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iorequestdeviceeject"
---

## 공식 설명

> The IoRequestDeviceEject routine notifies the PnP manager that the device eject button was pressed.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `PhysicalDeviceObject` | in | Pointer to the PDO for the device. |  |

## 출처

- Microsoft Learn: [IoRequestDeviceEject](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iorequestdeviceeject)
