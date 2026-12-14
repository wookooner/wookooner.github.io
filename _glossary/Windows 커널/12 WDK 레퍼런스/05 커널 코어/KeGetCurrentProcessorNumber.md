---
title: "KeGetCurrentProcessorNumber"
ko: "현재 프로세서 번호 조회"
kind: function
summary: "KeGetCurrentProcessorNumber 루틴은 호출자가 실행 중인 현재 프로세서의 시스템 할당 번호를 반환한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-kegetcurrentprocessornumber"
---

## 공식 설명

> The KeGetCurrentProcessorNumber routine returns the system-assigned number of the current processor on which the caller is running.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | See Remarks section. |
| 최소 지원 | Available starting with Windows 2000. |

## 반환값

KeGetCurrentProcessorNumber returns a ULONG value that represents the processor on which the caller is currently running.

## 출처

- Microsoft Learn: [KeGetCurrentProcessorNumber](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-kegetcurrentprocessornumber)
