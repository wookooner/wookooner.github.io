---
title: "RtlInitUTF8StringEx"
ko: "UTF-8 문자열 초기화(Ex)"
kind: function
summary: "RtlInitUTF8StringEx 루틴은 길이가 있는(counted) UTF-8 문자 문자열을 초기화한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Run-Time Library]]"
related: ["[[RtlInitAnsiString]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlinitutf8stringex"
---

## 공식 설명

> The RtlInitUTF8StringEx routine initializes a counted string of UTF-8 characters.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 최소 지원 | Windows 10, version 2004 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DestinationString` |  |  |  |
| `SourceString` |  |  |  |

## 반환값

Returns STATUS_NAME_TOO_LONG if the SourceString is too long.

## 출처

- Microsoft Learn: [RtlInitUTF8StringEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlinitutf8stringex)
