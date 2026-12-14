---
title: "RtlRunOnceInitialize"
ko: "RTL_RUN_ONCE 초기화"
kind: function
summary: "RtlRunOnceInitialize 루틴은 RTL_RUN_ONCE 구조체를 초기화한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlrunonceinitialize"
---

## 공식 설명

> The RtlRunOnceInitialize routine initializes a RTL_RUN_ONCE structure.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows Vista and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `RunOnce` | out | Pointer to the RTL_RUN_ONCE one-time initialization structure. |  |

## 반환값

None

## 출처

- Microsoft Learn: [RtlRunOnceInitialize](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlrunonceinitialize)
