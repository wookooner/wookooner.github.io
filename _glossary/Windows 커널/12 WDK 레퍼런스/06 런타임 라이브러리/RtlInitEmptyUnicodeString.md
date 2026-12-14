---
title: "RtlInitEmptyUnicodeString"
ko: "빈 유니코드 문자열 초기화"
kind: function
summary: "RtlInitEmptyUnicodeString에 대해 알아본다."
defined_in: "wdm.h"
decl: wdm
module: "[[Run-Time Library]]"
related: ["[[RtlInitUnicodeString]]", "[[UNICODE_STRING]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlinitemptyunicodestring"
---

## 공식 설명

> Learn more about: RtlInitEmptyUnicodeString

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 최소 지원 | Windows XP |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `UnicodeString` | out | Pointer to the UNICODE_STRING structure to be initialized. | [[UNICODE_STRING]] |
| `Buffer` | in | Pointer to a caller-allocated buffer to be used to contain a WCHAR string. |  |
| `BufferSize` | in | Length, in bytes, of the buffer that _Buffer_ points to. |  |

## 출처

- Microsoft Learn: [RtlInitEmptyUnicodeString](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlinitemptyunicodestring)
