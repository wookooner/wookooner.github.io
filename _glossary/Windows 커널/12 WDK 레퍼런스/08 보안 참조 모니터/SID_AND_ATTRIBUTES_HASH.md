---
title: "SID_AND_ATTRIBUTES_HASH"
ko: "SID와 특성 해시"
kind: struct
summary: "SID_AND_ATTRIBUTES_HASH 구조체에 대한 설명이다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[Security Reference Monitor]]"
related: ["[[TOKEN_ACCESS_INFORMATION]]", "[[SID]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-sid_and_attributes_hash"
---

## 공식 설명

> Learn more about the SID_AND_ATTRIBUTES_HASH structure.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| 최소 지원 | Windows Vista |

## 필드

- [[SID_AND_ATTRIBUTES_HASH.SidCount|SidCount]] — SID 수
- [[SID_AND_ATTRIBUTES_HASH.SidAttr|SidAttr]] — SID 특성 배열 포인터
- [[SID_AND_ATTRIBUTES_HASH.Hash[SID_HASH_SIZE]|Hash[SID_HASH_SIZE]]] — 해시 값 포인터 배열

## 출처

- Microsoft Learn: [SID_AND_ATTRIBUTES_HASH](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-sid_and_attributes_hash)
