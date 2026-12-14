---
title: "RtlFreeUTF8String"
ko: "UTF-8 문자열 저장소 해제"
kind: function
summary: "RtlFreeUTF8String 함수는 RtlUnicodeStringToUTF8String이 할당한 저장소를 해제한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Run-Time Library]]"
related: ["[[RtlUnicodeStringToUTF8String]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlfreeutf8string"
---

## 공식 설명

> The RtlFreeUTF8String function releases storage that was allocated by RtlUnicodeStringToUTF8String.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 최소 지원 | Windows 10, version 2004 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `utf8String` |  |  |  |

## 출처

- Microsoft Learn: [RtlFreeUTF8String](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlfreeutf8string)
