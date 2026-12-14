---
title: "ExInterlockedCompareExchange64"
ko: "64비트 비교 교환"
kind: function
summary: "ExInterlockedCompareExchange64 루틴은 한 정수 변수를 다른 변수와 비교하여 같으면 첫 번째 변수를 호출자가 제공한 값으로 설정한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exinterlockedcompareexchange64"
---

## 공식 설명

> The ExInterlockedCompareExchange64 routine compares one integer variable to another and, if they are equal, sets the first variable to a caller-supplied value.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Destination` | in, out | A pointer to an integer that will be compared and possibly replaced. |  |
| `Exchange` | in | A pointer to an integer that will replace the one at Destination if the comparison results in equality. |  |
| `Comperand` |  |  |  |
| `Lock` | in | A pointer to a caller-allocated spin-lock that is used if the host system does not support an 8-byte atomic compare-and-exchange operation. |  |

## 출처

- Microsoft Learn: [ExInterlockedCompareExchange64](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exinterlockedcompareexchange64)
