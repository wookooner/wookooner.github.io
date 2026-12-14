---
title: "RtlUpcaseUnicodeStringToCountedOemString"
ko: "대문자 카운티드 OEM 변환"
kind: function
summary: "RtlUpcaseUnicodeStringToCountedOemString 함수에 대해 설명한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Run-Time Library]]"
related: ["[[RtlFreeOemString]]", "[[RtlOemStringToCountedUnicodeString]]", "[[RtlUnicodeStringToCountedOemString]]", "[[RtlUnicodeStringToOemSize]]", "[[RtlUpcaseUnicodeStringToOemString]]", "[[RtlUpcaseUnicodeToOemN]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlupcaseunicodestringtocountedoemstring"
---

## 공식 설명

> Learn more about the RtlUpcaseUnicodeStringToCountedOemString function.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | < DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DestinationString` |  |  |  |
| `SourceString` | in | Pointer to the Unicode string to be translated. |  |
| `AllocateDestinationString` | in | Set to TRUE if RtlUpcaseUnicodeStringToCountedOemString should allocate the buffer space for the DestinationString, FALSE otherwise. | [[RtlFreeOemString]] |

## 반환값

RtlUpcaseUnicodeStringToCountedOemString returns STATUS_SUCCESS if it returns a translated string at DestinationString.

## 출처

- Microsoft Learn: [RtlUpcaseUnicodeStringToCountedOemString](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlupcaseunicodestringtocountedoemstring)
