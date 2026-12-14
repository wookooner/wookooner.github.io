---
title: "KeRegisterProcessorChangeCallback"
ko: "프로세서 변경 콜백 등록"
kind: function
summary: "KeRegisterProcessorChangeCallback 루틴은 하드웨어 파티션에 새 프로세서가 추가될 때 운영체제가 드라이버에 알리도록 콜백 함수를 운영체제에 등록한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[KE_PROCESSOR_CHANGE_NOTIFY_CONTEXT]]", "[[KeDeregisterProcessorChangeCallback]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keregisterprocessorchangecallback"
---

## 공식 설명

> The KeRegisterProcessorChangeCallback routine registers a callback function with the operating system so that the operating system will notify the driver when a new processor is added to the hardware partition.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `CallbackFunction` | in | A pointer to a driver-supplied processor change callback function that is to be called by the operating system whenever a new processor is added to the hardware partition. | [[KE_PROCESSOR_CHANGE_NOTIFY_CONTEXT]] |
| `CallbackContext` | in, optional | A driver-supplied context that is passed to the callback function. |  |
| `Flags` | in | Optional flags that modify the behavior of the KeRegisterProcessorChangeCallback routine. |  |

## 반환값

KeRegisterProcessorChangeCallback returns a non-NULL callback registration handle if the callback function is successfully registered with the operating system.

## 출처

- Microsoft Learn: [KeRegisterProcessorChangeCallback](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keregisterprocessorchangecallback)
