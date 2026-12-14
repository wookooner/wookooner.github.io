---
title: "RtlUTF8StringToUnicodeString"
ko: "UTF8를 유니코드 문자열로 변환"
kind: function
summary: "RtlUTF8StringToUnicodeString 함수는 지정한 UTF8 원본 문자열을 현재 시스템 로캘 정보에 따라 유니코드 문자열로 변환한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Run-Time Library]]"
related: ["[[RtlFreeUnicodeString]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlutf8stringtounicodestring"
---

## 공식 설명

> The RtlUTF8StringToUnicodeString function converts the specified UTF8 source string into a Unicode string in accordance with the current system locale information.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 최소 지원 | Windows 10, version 2004 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DestinationString` |  | If *AllocateDestinationString* is TRUE, the routine allocates a new buffer to hold the string data, updates the Buffer member of *DestinationString* to point to the new buffer, and set the maximum length field. |  |
| `SourceString` |  |  |  |
| `AllocateDestinationString` |  |  |  |

## 반환값

If the conversion succeeds, RtlUTF8StringToUnicodeString returns STATUS_SUCCESS.

## 출처

- Microsoft Learn: [RtlUTF8StringToUnicodeString](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlutf8stringtounicodestring)
