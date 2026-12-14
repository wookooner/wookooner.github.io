---
title: "RtlFindLeastSignificantBit"
ko: "최하위 1 비트 위치 반환"
kind: function
summary: "RtlFindLeastSignificantBit 루틴은 매개변수에서 0이 아닌 최하위 비트의 0 기반 위치를 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlfindleastsignificantbit"
---

## 공식 설명

> The RtlFindLeastSignificantBit routine returns the zero-based position of the least significant nonzero bit in its parameter.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Set` | in | The 64-bit value to be searched for its least significant nonzero bit. |  |

## 반환값

The zero-based bit position of the least significant nonzero bit, or -1 if every bit is zero.

## 출처

- Microsoft Learn: [RtlFindLeastSignificantBit](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlfindleastsignificantbit)
