---
title: "RtlFreeOemString"
ko: "OEM 문자열 저장소 해제"
kind: function
summary: "RtlFreeOemString 루틴은 Rtl..ToOemString 루틴이 할당한 저장소를 해제한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlfreeoemstring"
---

## 공식 설명

> The RtlFreeOemString routine releases storage that was allocated by any of the Rtl..ToOemString routines.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | < DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `OemString` | in, out | Pointer to the OEM string buffer that was allocated by a preceding call to RtlUnicodeStringToCountedOemString, RtlUnicodeStringToOemString, RtlUpcaseUnicodeStringToCountedOemString, or RtlUpcaseUnicodeStringToOemString. |  |

## 반환값

None

## 출처

- Microsoft Learn: [RtlFreeOemString](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlfreeoemstring)
