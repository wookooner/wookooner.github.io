---
title: "KeQueryHardwareCounterConfiguration"
ko: "하드웨어 카운터 구성 조회"
kind: function
summary: "KeQueryHardwareCounterConfiguration 루틴은 스레드 프로파일링에 사용할 하드웨어 카운터 목록을 운영 체제에 조회한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-kequeryhardwarecounterconfiguration"
---

## 공식 설명

> The KeQueryHardwareCounterConfiguration routine queries the operating system for the list of hardware counters to use for thread profiling.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows 7 and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `CounterArray` | out | A pointer to a caller-allocated buffer into which the routine writes an array of elements of type HARDWARE_COUNTER. |  |
| `MaximumCount` | in | Specifies the maximum number of elements that the routine can write to the buffer that is pointed to by the *CounterArray* parameter. |  |
| `Count` | out | A pointer to a location into which the routine writes the number of array elements that it has written to the buffer that is pointed to by the *CounterArray* parameter. |  |

## 반환값

KeQueryHardwareCounterConfiguration returns STATUS_SUCCESS if the call is successful.

## 출처

- Microsoft Learn: [KeQueryHardwareCounterConfiguration](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-kequeryhardwarecounterconfiguration)
