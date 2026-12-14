---
title: "RtlRandomEx"
ko: "난수 반환(확장)"
kind: function
summary: "RtlRandomEx 루틴은 주어진 시드 값으로 생성된 난수를 반환한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlrandomex"
---

## 공식 설명

> The RtlRandomEx routine returns a random number that was generated from a given seed value.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | < DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows XP |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Seed` | in, out | Unsigned long value from which to generate a random number. |  |

## 반환값

RtlRandomEx returns a random number in the range [0..MAXLONG-1].

## 출처

- Microsoft Learn: [RtlRandomEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlrandomex)
