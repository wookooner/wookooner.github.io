---
title: "RtlAnsiStringToUnicodeSize"
ko: "ANSI→유니코드 변환 필요 바이트"
kind: function
summary: "RtlAnsiStringToUnicodeSize 루틴은 ANSI 문자열을 유니코드 문자열로 변환해 담는 데 필요한 바이트 수를 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlansistringtounicodesize"
---

## 공식 설명

> The RtlAnsiStringToUnicodeSize routine returns the number of bytes required to hold an ANSI string converted into a Unicode string.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `STRING` | in | Pointer to a buffer containing the ANSI string. |  |

## 출처

- Microsoft Learn: [RtlAnsiStringToUnicodeSize](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlansistringtounicodesize)
