---
title: "KE_PROCESSOR_CHANGE_NOTIFY_STATE"
ko: "프로세서 변경 알림 상태"
kind: type
summary: "KE_PROCESSOR_CHANGE_NOTIFY_STATE 열거형을 설명하는 항목이다."
defined_in: "wdm.h"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ne-wdm-ke_processor_change_notify_state"
---

## 공식 설명

> This topic describes the KE_PROCESSOR_CHANGE_NOTIFY_STATE enumeration.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 값

- [[KE_PROCESSOR_CHANGE_NOTIFY_STATE.KeProcessorAddStartNotify|KeProcessorAddStartNotify]] — 프로세서 추가 시작 통지
- [[KE_PROCESSOR_CHANGE_NOTIFY_STATE.KeProcessorAddCompleteNotify|KeProcessorAddCompleteNotify]] — 프로세서 추가 완료 통지
- [[KE_PROCESSOR_CHANGE_NOTIFY_STATE.KeProcessorAddFailureNotify|KeProcessorAddFailureNotify]] — 프로세서 추가 실패 통지

## 출처

- Microsoft Learn: [KE_PROCESSOR_CHANGE_NOTIFY_STATE](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ne-wdm-ke_processor_change_notify_state)
