---
title: "RtlOemStringToUnicodeString"
ko: "OEM→유니코드 문자열 변환"
kind: function
summary: "RtlOemStringToUnicodeString 루틴은 현재 시스템 OEM 코드 페이지를 사용하여 주어진 원본 문자열을 null로 끝나는 유니코드 문자열로 변환한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtloemstringtounicodestring"
---

## 공식 설명

> The RtlOemStringToUnicodeString routine translates a given source string into a null-terminated Unicode string using the current system OEM code page.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | < DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DestinationString` |  |  |  |
| `SourceString` | in | Pointer to the OEM string to be translated to Unicode. |  |
| `AllocateDestinationString` | in | Set to TRUE if RtlOemStringToUnicodeString should allocate the buffer space for the DestinationString, FALSE otherwise. |  |

## 반환값

RtlOemStringToUnicodeString returns STATUS_SUCCESS if it returns a translated string at DestinationString.

## 출처

- Microsoft Learn: [RtlOemStringToUnicodeString](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtloemstringtounicodestring)
