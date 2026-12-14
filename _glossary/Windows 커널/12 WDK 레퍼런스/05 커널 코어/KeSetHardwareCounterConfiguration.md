---
title: "KeSetHardwareCounterConfiguration"
ko: "하드웨어 카운터 구성 설정"
kind: function
summary: "KeSetHardwareCounterConfiguration 루틴은 스레드 프로파일링에 사용할 하드웨어 카운터 목록을 지정한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-kesethardwarecounterconfiguration"
---

## 공식 설명

> The KeSetHardwareCounterConfiguration routine specifies a list of hardware counters to use for thread profiling.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 7. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `CounterArray` | in | A pointer to a HARDWARE_COUNTER array that describes the hardware counter configuration to use for thread profiling. |  |
| `Count` | in | Specifies the number of elements in the array that is pointed to by the *CounterArray* parameter. |  |

## 반환값

KeSetHardwareCounterConfiguration returns STATUS_SUCCESS if the call is successful.

## 출처

- Microsoft Learn: [KeSetHardwareCounterConfiguration](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-kesethardwarecounterconfiguration)
