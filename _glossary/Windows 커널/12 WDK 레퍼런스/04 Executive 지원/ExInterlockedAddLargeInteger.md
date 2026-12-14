---
title: "ExInterlockedAddLargeInteger"
ko: "LARGE_INTEGER 원자적 더하기"
kind: function
summary: "ExInterlockedAddLargeInteger 루틴은 지정한 변수에 큰 정수 값을 원자적 작업으로 더한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exinterlockedaddlargeinteger"
---

## 공식 설명

> The ExInterlockedAddLargeInteger routine adds a large integer value to the specified variable as an atomic operation.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows 2000 and later versions of Windows. Not available in Windows 98 or Windows Me. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Addend` | in, out | A pointer to the variable to be adjusted by the Increment value. |  |
| `Increment` | in | Specifies a value to be added to Addend. |  |
| `Lock` | in, out | A pointer to a spin lock to be used to synchronize access to Addend. |  |

## 반환값

ExInterlockedAddLargeInteger returns the initial value of the Addend parameter.

## 출처

- Microsoft Learn: [ExInterlockedAddLargeInteger](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exinterlockedaddlargeinteger)
