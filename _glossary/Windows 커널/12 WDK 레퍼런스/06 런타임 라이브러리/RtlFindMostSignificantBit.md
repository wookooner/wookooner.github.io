---
title: "RtlFindMostSignificantBit"
ko: "최상위 1 비트 위치 반환"
kind: function
summary: "RtlFindMostSignificantBit 루틴은 매개변수에서 0이 아닌 최상위 비트의 0 기반 위치를 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlfindmostsignificantbit"
---

## 공식 설명

> The RtlFindMostSignificantBit routine returns the zero-based position of the most significant nonzero bit in its parameter.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Set` | in | The 64-bit value to be searched for its most significant nonzero bit. |  |

## 반환값

The zero-based bit position of the most significant nonzero bit, or -1 if every bit is zero.

## 출처

- Microsoft Learn: [RtlFindMostSignificantBit](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlfindmostsignificantbit)
