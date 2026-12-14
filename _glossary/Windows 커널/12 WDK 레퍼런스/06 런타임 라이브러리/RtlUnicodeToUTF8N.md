---
title: "RtlUnicodeToUTF8N"
ko: "유니코드를 UTF-8로 변환"
kind: function
summary: "wdm.h의 RtlUnicodeToUTF8N 루틴은 유니코드 문자열을 UTF-8 문자열로 변환하며, UTF-8 출력은 유니코드 입력 문자열이 null 종료일 때만 null 종료된다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlunicodetoutf8n"
---

## 공식 설명

> The RtlUnicodeToUTF8N routine in wdm.h converts a Unicode string to a UTF-8 string. The UTF-8 output is null-terminated only if the Unicode input string is.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows 7 and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `UTF8StringDestination` | out | A pointer to a caller-allocated destination buffer into which the routine writes the UTF-8 output string. |  |
| `UTF8StringMaxByteCount` | in | Specifies the maximum number of bytes that the routine can write to the buffer that UTF8StringDestination points to. |  |
| `UTF8StringActualByteCount` | out | A pointer to a location into which the routine writes the actual number of bytes that it has written to the buffer that UTF8StringDestination points to. |  |
| `UnicodeStringSource` | in | A pointer to the Unicode source string. |  |
| `UnicodeStringByteCount` | in | Specifies the number of bytes in the Unicode source string that the UnicodeStringSource parameter points to. |  |

## 반환값

RtlUnicodeToUTF8N returns STATUS_SUCCESS if the call is successful and all Unicode character codes in the input string were converted to the corresponding UTF-8 character codes in the output string.

## 출처

- Microsoft Learn: [RtlUnicodeToUTF8N](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlunicodetoutf8n)
