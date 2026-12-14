---
title: "RtlRaiseCustomSystemEventTrigger"
ko: "사용자 지정 시스템 이벤트 트리거 발생"
kind: function
summary: "NT 서비스와 커널 모드 및 사용자 모드 드라이버가 장치에 대한 사용자 지정 트리거를 발생시킬 수 있게 한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlraisecustomsystemeventtrigger"
---

## 공식 설명

> Allows NT services and kernel-mode and user-mode drivers to raise a custom trigger for a device.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 10, version 1803 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `TriggerConfig` | _In_ | A pointer to a _CUSTOM_SYSTEM_EVENT_TRIGGER_CONFIG structure that contains the trigger identifier. |  |

## 반환값

This function returns STATUS_SUCCESS if the custom trigger was raised.

## 출처

- Microsoft Learn: [RtlRaiseCustomSystemEventTrigger](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlraisecustomsystemeventtrigger)
