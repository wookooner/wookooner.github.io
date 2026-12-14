---
title: "KeInitializeTimerEx"
ko: "확장 타이머 객체 초기화"
kind: function
summary: "KeInitializeTimerEx 루틴은 확장 커널 타이머 객체를 초기화한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keinitializetimerex"
---

## 공식 설명

> The KeInitializeTimerEx routine initializes an extended kernel timer object.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Timer` | out | Pointer to a timer object, for which the caller provides the storage. |  |
| `Type` | in | Specifies the type of the timer object, either NotificationTimer or SynchronizationTimer. |  |

## 출처

- Microsoft Learn: [KeInitializeTimerEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keinitializetimerex)
