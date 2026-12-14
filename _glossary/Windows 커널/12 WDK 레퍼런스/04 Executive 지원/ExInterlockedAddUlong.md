---
title: "ExInterlockedAddUlong"
ko: "ULONG 원자적 더하기"
kind: function
summary: "ExInterlockedAddUlong 루틴은 부호 없는 long 값을 지정한 부호 없는 정수에 원자적 작업으로 더한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exinterlockedaddulong"
---

## 공식 설명

> The ExInterlockedAddUlong routine adds an unsigned long value to a given unsigned integer as an atomic operation.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Addend` | in, out | A pointer to an unsigned long integer whose value is to be adjusted by the Increment value. |  |
| `Increment` | in | Specifies an unsigned long integer to be added. |  |
| `Lock` | in, out | A pointer to a spin lock to be used to synchronize access to the Addend. |  |

## 반환값

ExInterlockedAddUlong returns the original (unsummed) value of the Addend.

## 출처

- Microsoft Learn: [ExInterlockedAddUlong](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exinterlockedaddulong)
