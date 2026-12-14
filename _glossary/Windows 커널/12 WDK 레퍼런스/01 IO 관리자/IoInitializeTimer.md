---
title: "IoInitializeTimer"
ko: "IoTimer 루틴 설정"
kind: function
summary: "IoInitializeTimer 루틴은 지정한 장치 객체와 연결된 드라이버 제공 IoTimer 루틴을 설정한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[IoStartTimer]]", "[[IoStopTimer]]", "[[IO_TIMER_ROUTINE]]", "[[KeInitializeTimer]]", "[[KeSetTimer]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioinitializetimer"
---

## 공식 설명

> The IoInitializeTimer routine sets up a driver-supplied IoTimer routine associated with a given device object.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DeviceObject` | in | Pointer to a device object representing a device on which I/O operations can time out. |  |
| `TimerRoutine` | in | Pointer to the driver-supplied *IoTimer* routine. |  |
| `Context` | in, optional | Pointer to the driver-determined context with which its *IoTimer* routine will be called. |  |

## 반환값

IoInitializeTimer returns STATUS_SUCCESS if the *IoTimer* routine is set up.

## 출처

- Microsoft Learn: [IoInitializeTimer](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioinitializetimer)
