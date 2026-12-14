---
title: "RtlUTF8ToUnicodeN"
ko: "UTF-8을 유니코드로 변환"
kind: function
summary: "wdm.h의 RtlUTF8ToUnicodeN 루틴은 UTF-8 문자열을 유니코드 문자열로 변환하며, 유니코드 출력은 UTF-8 입력 문자열이 null 종료일 때만 null 종료된다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlutf8tounicoden"
---

## 공식 설명

> The RtlUTF8ToUnicodeN routine in wdm.h converts a UTF-8 string to a Unicode string. The Unicode output is null-terminated only if the UTF-8 input string is.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows 7 and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `UnicodeStringDestination` | out, optional | A pointer to a caller-allocated destination buffer into which the routine writes the Unicode output string. |  |
| `UnicodeStringMaxByteCount` | in | Specifies the maximum number of bytes that the routine can write to the buffer that UnicodeStringDestination points to. |  |
| `UnicodeStringActualByteCount` | out | A pointer to a location into which the routine writes the actual number of bytes that the routine has written to the buffer that UnicodeStringDestination points to. |  |
| `UTF8StringSource` | in | A pointer to the UTF-8 source string. |  |
| `UTF8StringByteCount` | in | Specifies the number of bytes in the UTF-8 source string that the UTF8StringSource parameter points to. |  |

## 반환값

RtlUTF8ToUnicodeN returns STATUS_SUCCESS if the call is successful and all UTF-8 character codes in the input string were converted to the corresponding Unicode character codes in the output string.

## 출처

- Microsoft Learn: [RtlUTF8ToUnicodeN](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlutf8tounicoden)
