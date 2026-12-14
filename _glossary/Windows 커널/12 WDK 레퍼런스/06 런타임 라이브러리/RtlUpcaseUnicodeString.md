---
title: "RtlUpcaseUnicodeString"
ko: "유니코드 문자열 대문자 변환"
kind: function
summary: "RtlUpcaseUnicodeString 루틴은 원본 문자열의 복사본을 대문자로 변환하여 대상 버퍼에 쓴다."
defined_in: "ntddk.h · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode)"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlupcaseunicodestring"
---

## 공식 설명

> The RtlUpcaseUnicodeString routine converts a copy of the source string to uppercase and writes the converted string in the destination buffer.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode) |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DestinationString` | in, out | Pointer to a caller-allocated buffer for the converted Unicode string. |  |
| `SourceString` | in | Pointer to the source Unicode string to be converted to uppercase. |  |
| `AllocateDestinationString` | in | Specifies if RtlUpcaseUnicodeString is to allocate the buffer space for the DestinationString. |  |

## 반환값

If the operation succeeds, RtlUpcaseUnicodeString returns STATUS_SUCCESS.

## 출처

- Microsoft Learn: [RtlUpcaseUnicodeString](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlupcaseunicodestring)
