---
title: "POOL_CREATE_EXTENDED_PARAMETER_TYPE"
ko: "풀 생성 확장 매개변수 유형"
kind: type
summary: "ExCreatePool에 전달할 수 있는 확장 매개변수의 유형을 열거한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Memory Manager]]"
related: ["[[ExCreatePool]]", "[[POOL_CREATE_EXTENDED_PARAMETER]]", "[[POOL_CREATE_EXTENDED_PARAMS]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ne-wdm-pool_create_extended_parameter_type"
---

## 공식 설명

> Enumerates the types of extended parameters that can be passed to ExCreatePool.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 값

- [[POOL_CREATE_EXTENDED_PARAMETER_TYPE.PoolCreateExtendedParameterInvalidType|PoolCreateExtendedParameterInvalidType]] — 잘못된 유형
- [[POOL_CREATE_EXTENDED_PARAMETER_TYPE.PoolCreateExtendedParameterName|PoolCreateExtendedParameterName]] — 풀 이름 매개변수

## 출처

- Microsoft Learn: [POOL_CREATE_EXTENDED_PARAMETER_TYPE](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ne-wdm-pool_create_extended_parameter_type)
