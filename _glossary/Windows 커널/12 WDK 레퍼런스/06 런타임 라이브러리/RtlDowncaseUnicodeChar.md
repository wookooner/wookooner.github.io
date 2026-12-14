---
title: "RtlDowncaseUnicodeChar"
ko: "유니코드 문자를 소문자로 변환"
kind: function
summary: "RtlDowncaseUnicodeChar 루틴은 지정한 유니코드 문자를 소문자로 변환한다."
defined_in: "wdm.h · Ntoskrnl.exe; Ntdll.dll"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtldowncaseunicodechar"
---

## 공식 설명

> The RtlDowncaseUnicodeChar routine converts the specified Unicode character to lowercase.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | Ntoskrnl.lib; Ntdll.lib · Ntoskrnl.exe; Ntdll.dll |
| 최소 지원 | Available in Windows XP and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SourceCharacter` | in | Specifies the character to convert. |  |

## 반환값

RtlDowncaseUnicodeChar returns the lowercase value of the Unicode character.

## 출처

- Microsoft Learn: [RtlDowncaseUnicodeChar](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtldowncaseunicodechar)
