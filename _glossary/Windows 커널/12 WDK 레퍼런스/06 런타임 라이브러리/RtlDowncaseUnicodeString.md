---
title: "RtlDowncaseUnicodeString"
ko: "유니코드 문자열 소문자 변환"
kind: function
summary: "RtlDowncaseUnicodeString 루틴은 지정한 유니코드 원본 문자열을 소문자로 변환한다. 변환은 현재 시스템 로캘 정보를 따른다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtldowncaseunicodestring"
---

## 공식 설명

> The RtlDowncaseUnicodeString routine converts the specified Unicode source string to lowercase. The translation conforms to the current system locale information.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | < DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DestinationString` |  |  |  |
| `SourceString` | in | Pointer to the source Unicode string to be converted to lowercase. |  |
| `AllocateDestinationString` | in | Set to TRUE if RtlDowncaseUnicodeString should allocate the buffer space for the DestinationString, FALSE otherwise. |  |

## 반환값

If the operation succeeds, RtlDowncaseUnicodeString returns STATUS_SUCCESS.

## 출처

- Microsoft Learn: [RtlDowncaseUnicodeString](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtldowncaseunicodestring)
