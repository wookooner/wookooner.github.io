---
title: "POOL_CREATE_EXTENDED_PARAMETER"
ko: "풀 생성 확장 매개변수"
kind: struct
summary: "ExCreatePool에 제공되는 개별 확장 매개변수를 설명한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Memory Manager]]"
related: ["[[ExCreatePool]]", "[[POOL_CREATE_EXTENDED_PARAMS]]", "[[POOL_CREATE_EXTENDED_PARAMETER_TYPE]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-pool_create_extended_parameter"
---

## 공식 설명

> Describes an individual extended parameter supplied to ExCreatePool.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 필드

- [[POOL_CREATE_EXTENDED_PARAMETER.Type|Type]] — 매개변수 유형
- [[POOL_CREATE_EXTENDED_PARAMETER.DUMMYUNIONNAME|DUMMYUNIONNAME]] — 매개변수 데이터 공용체
- [[POOL_CREATE_EXTENDED_PARAMETER.DUMMYUNIONNAME.PoolName|DUMMYUNIONNAME.PoolName]] — 풀 이름

## 출처

- Microsoft Learn: [POOL_CREATE_EXTENDED_PARAMETER](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-pool_create_extended_parameter)
