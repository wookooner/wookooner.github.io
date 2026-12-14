---
title: "RtlUpcaseUnicodeChar"
ko: "유니코드 문자 대문자 변환"
kind: function
summary: "RtlUpcaseUnicodeChar 루틴은 지정한 유니코드 문자를 대문자로 변환한다."
defined_in: "wdm.h · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode)"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlupcaseunicodechar"
---

## 공식 설명

> The RtlUpcaseUnicodeChar routine converts the specified Unicode character to uppercase.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode) |
| 최소 지원 | Available in Windows 2000 and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SourceCharacter` | in | Specifies the character to convert. |  |

## 반환값

RtlUpcaseUnicodeChar returns the uppercase version of the specified Unicode character.

## 출처

- Microsoft Learn: [RtlUpcaseUnicodeChar](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlupcaseunicodechar)
