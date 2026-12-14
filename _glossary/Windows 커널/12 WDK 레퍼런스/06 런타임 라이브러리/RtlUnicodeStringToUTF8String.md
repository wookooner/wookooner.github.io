---
title: "RtlUnicodeStringToUTF8String"
ko: "유니코드를 UTF8 문자열로 변환"
kind: function
summary: "RtlUnicodeStringToUTF8String 함수는 지정한 유니코드 원본 문자열을 UTF8 문자열로 변환한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Run-Time Library]]"
related: ["[[RtlFreeUTF8String]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlunicodestringtoutf8string"
---

## 공식 설명

> The RtlUnicodeStringToUTF8String function converts the specified Unicode source string into an UTF8 string.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 최소 지원 | Windows 10, version 2004 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DestinationString` |  |  |  |
| `SourceString` |  |  |  |
| `AllocateDestinationString` |  |  |  |

## 반환값

If the conversion succeeds, RtlUnicodeStringToUTF8String returns STATUS_SUCCESS.

## 출처

- Microsoft Learn: [RtlUnicodeStringToUTF8String](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlunicodestringtoutf8string)
