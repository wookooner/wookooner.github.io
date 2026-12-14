---
title: "ACE_HEADER"
ko: "ACE 헤더 구조체"
kind: struct
aliases: ["PACE_HEADER"]
summary: "ACE_HEADER 구조체는 액세스 제어 항목(ACE)의 유형과 크기를 설명한다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[Security Reference Monitor]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_ace_header"
---

## 공식 설명

> The ACE_HEADER structure describes the type and size of an access-control entry (ACE).

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |

## 필드

- [[ACE_HEADER.AceType|AceType]] — ACE 형식
- [[ACE_HEADER.AceFlags|AceFlags]] — ACE 제어 플래그
- [[ACE_HEADER.AceSize|AceSize]] — ACE 크기

## 출처

- Microsoft Learn: [ACE_HEADER](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_ace_header)
