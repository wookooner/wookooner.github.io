---
title: "IoStartTimer"
ko: "IoTimer 시작"
kind: function
summary: "wdm.h의 IoStartTimer 루틴은 지정한 장치 객체와 연결된 타이머를 활성화하여 드라이버 제공 IoTimer 루틴이 초당 한 번 호출되도록 한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iostarttimer"
---

## 공식 설명

> The IoStartTimer routine in wdm.h enables the timer associated with a given device object so the driver-supplied IoTimer routine is called once per second.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DeviceObject` | in | Pointer to a device object whose timer routine is to be called. |  |

## 출처

- Microsoft Learn: [IoStartTimer](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iostarttimer)
