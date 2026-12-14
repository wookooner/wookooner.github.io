---
title: "RtlInitUTF8String"
ko: "UTF-8 문자열 초기화"
kind: function
summary: "RtlInitUTF8String 함수는 길이가 있는(counted) UTF-8 문자 문자열을 초기화한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Run-Time Library]]"
related: ["[[RtlInitAnsiString]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlinitutf8string"
---

## 공식 설명

> The RtlInitUTF8String function initializes a counted string of UTF-8 characters.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Windows 10, version 2004 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DestinationString` |  |  |  |
| `SourceString` |  |  |  |

## 반환값

None

## 출처

- Microsoft Learn: [RtlInitUTF8String](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlinitutf8string)
