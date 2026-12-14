---
title: "RtlCreateUnicodeString"
ko: "카운티드 유니코드 문자열 생성"
kind: function
summary: "RtlCreateUnicodeString 루틴은 새 카운티드 유니코드 문자열을 생성한다."
defined_in: "ntifs.h · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode)"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlcreateunicodestring"
---

## 공식 설명

> The RtlCreateUnicodeString routine creates a new counted Unicode string.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode) |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DestinationString` | out | Pointer to the newly allocated and initialized Unicode string. |  |
| `SourceString` | in | Pointer to a null-terminated Unicode string with which to initialize the new string. |  |

## 반환값

RtlCreateUnicodeString returns TRUE if the Unicode string was successfully created, FALSE otherwise.

## 출처

- Microsoft Learn: [RtlCreateUnicodeString](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlcreateunicodestring)
