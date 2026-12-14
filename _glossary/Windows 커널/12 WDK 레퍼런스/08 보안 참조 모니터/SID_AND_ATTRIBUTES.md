---
title: "SID_AND_ATTRIBUTES"
ko: "SID와 특성 구조체"
kind: struct
summary: "SID_AND_ATTRIBUTES 구조체는 보안 식별자(SID)와 그 특성을 나타낸다. SID는 사용자나 그룹을 고유하게 식별하는 데 사용된다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[Security Reference Monitor]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_sid_and_attributes"
---

## 공식 설명

> The SID_AND_ATTRIBUTES structure represents a security identifier (SID) and its attributes. SIDs are used to uniquely identify users or groups.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |

## 필드

- [[SID_AND_ATTRIBUTES.Sid|Sid]] — SID 포인터
- [[SID_AND_ATTRIBUTES.Attributes|Attributes]] — SID 특성

## 출처

- Microsoft Learn: [SID_AND_ATTRIBUTES](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_sid_and_attributes)
