---
title: "RtlUpperString"
ko: "문자열 대문자 복사"
kind: function
summary: "RtlUpperString 루틴은 주어진 SourceString을 대문자로 변환하며 DestinationString 버퍼에 복사한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlupperstring"
---

## 공식 설명

> The RtlUpperString routine copies the given SourceString to the DestinationString buffer, converting it to uppercase.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DestinationString` | in, out | Pointer to the buffer for the converted destination string. |  |
| `SourceString` | in | Pointer to the source string to be converted to uppercase. |  |

## 반환값

None

## 출처

- Microsoft Learn: [RtlUpperString](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlupperstring)
