---
title: "ExInterlockedAddLargeStatistic"
ko: "LARGE_INTEGER 인터락 더하기"
kind: function
summary: "ExInterlockedAddLargeStatistic 루틴은 LARGE_INTEGER 변수에 ULONG 증가 값을 인터락 방식으로 더한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exinterlockedaddlargestatistic"
---

## 공식 설명

> The ExInterlockedAddLargeStatistic routine performs an interlocked addition of a ULONG increment value to a LARGE_INTEGER variable.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Addend` | in | A pointer to the LARGE_INTEGER variable that is incremented by the value of Increment. |  |
| `Increment` | in | Specifies a ULONG value that is added to the variable that Addend points to. |  |

## 출처

- Microsoft Learn: [ExInterlockedAddLargeStatistic](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exinterlockedaddlargestatistic)
