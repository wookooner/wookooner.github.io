---
title: "RtlNumberOfSetBitsUlongPtr"
ko: "ULONG_PTR 설정 비트 개수 반환"
kind: function
summary: "RtlNumberOfSetBitsUlongPtr 루틴은 지정한 ULONG_PTR 정수 값에서 1로 설정된 비트의 수를 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlnumberofsetbitsulongptr"
---

## 공식 설명

> The RtlNumberOfSetBitsUlongPtr routine returns the number of bits in the specified ULONG_PTR integer value that are set to one.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows Vista. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Target` | in | A ULONG_PTR integer value. |  |

## 반환값

RtlNumberOfSetBitsUlongPtr returns a count of the bits in the Target parameter that are set to one.

## 출처

- Microsoft Learn: [RtlNumberOfSetBitsUlongPtr](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlnumberofsetbitsulongptr)
