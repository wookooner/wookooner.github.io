---
title: "POOL_EXTENDED_PARAMETER_TYPE"
ko: "풀 확장 매개변수 유형"
kind: type
summary: "POOL_EXTENDED_PARAMETER_TYPE에 대해 더 알아보는 항목이다."
defined_in: "wdm.h"
decl: wdm
module: "[[Memory Manager]]"
related: ["[[ExAllocatePool3]]", "[[POOL_EXTENDED_PARAMETER]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ne-wdm-pool_extended_parameter_type"
---

## 공식 설명

> Learn more about: POOL_EXTENDED_PARAMETER_TYPE

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Windows 10, version 2004 |

## 값

- [[POOL_EXTENDED_PARAMETER_TYPE.PoolExtendedParameterInvalidType|PoolExtendedParameterInvalidType]] — 잘못된 확장 매개변수 유형
- [[POOL_EXTENDED_PARAMETER_TYPE.PoolExtendedParameterPriority|PoolExtendedParameterPriority]] — 풀 할당 우선순위
- [[POOL_EXTENDED_PARAMETER_TYPE.PoolExtendedParameterSecurePool|PoolExtendedParameterSecurePool]] — 보안 풀 매개변수
- [[POOL_EXTENDED_PARAMETER_TYPE.PoolExtendedParameterNumaNode|PoolExtendedParameterNumaNode]] — 선호 NUMA 노드
- [[POOL_EXTENDED_PARAMETER_TYPE.PoolExtendedParameterMax|PoolExtendedParameterMax]] — 내부용 최댓값

## 출처

- Microsoft Learn: [POOL_EXTENDED_PARAMETER_TYPE](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ne-wdm-pool_extended_parameter_type)
