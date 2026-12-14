---
title: "GENERIC_MAPPING"
ko: "일반 접근 권한 매핑"
kind: struct
aliases: ["PGENERIC_MAPPING"]
summary: "각 일반(generic) 접근 권한에 대응하는 특정 접근 권한의 ACCESS_MASK 값을 기술하는 구조체."
defined_in: "wdm.h"
decl: wdm
module: "[[Security Reference Monitor]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_generic_mapping"
---

## 공식 설명

> The GENERIC_MAPPING structure describes the ACCESS_MASK value of specific access rights associated with each type of generic access right.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 필드

- [[GENERIC_MAPPING.GenericRead|GenericRead]] — GENERIC_READ 매핑
- [[GENERIC_MAPPING.GenericWrite|GenericWrite]] — GENERIC_WRITE 매핑
- [[GENERIC_MAPPING.GenericExecute|GenericExecute]] — GENERIC_EXECUTE 매핑
- [[GENERIC_MAPPING.GenericAll|GenericAll]] — GENERIC_ALL 매핑

## 출처

- Microsoft Learn: [GENERIC_MAPPING](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_generic_mapping)
