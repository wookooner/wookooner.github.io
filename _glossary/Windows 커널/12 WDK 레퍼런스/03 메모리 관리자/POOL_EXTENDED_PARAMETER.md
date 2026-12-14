---
title: "POOL_EXTENDED_PARAMETER"
ko: "풀 확장 매개변수"
kind: struct
summary: "POOL_EXTENDED_PARAMETER에 대해 알아본다."
defined_in: "wdm.h"
decl: wdm
module: "[[Memory Manager]]"
related: ["[[POOL_EXTENDED_PARAMETER_TYPE]]", "[[ExAllocatePool3]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-pool_extended_parameter"
---

## 공식 설명

> Learn more about: POOL_EXTENDED_PARAMETER

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Windows 10, version 2004 |

## 필드

- [[POOL_EXTENDED_PARAMETER.DUMMYSTRUCTNAME|DUMMYSTRUCTNAME]]
- [[POOL_EXTENDED_PARAMETER.DUMMYSTRUCTNAME.Type|DUMMYSTRUCTNAME.Type]] — 매개변수 유형
- [[POOL_EXTENDED_PARAMETER.DUMMYSTRUCTNAME.Optional|DUMMYSTRUCTNAME.Optional]] — 선택 사항 여부
- [[POOL_EXTENDED_PARAMETER.DUMMYSTRUCTNAME.Reserved|DUMMYSTRUCTNAME.Reserved]] — 향후 사용 예약
- [[POOL_EXTENDED_PARAMETER.DUMMYUNIONNAME|DUMMYUNIONNAME]]
- [[POOL_EXTENDED_PARAMETER.DUMMYUNIONNAME.Reserved2|DUMMYUNIONNAME.Reserved2]]
- [[POOL_EXTENDED_PARAMETER.DUMMYUNIONNAME.Reserved3|DUMMYUNIONNAME.Reserved3]]
- [[POOL_EXTENDED_PARAMETER.DUMMYUNIONNAME.Priority|DUMMYUNIONNAME.Priority]] — 풀 우선순위
- [[POOL_EXTENDED_PARAMETER.DUMMYUNIONNAME.SecurePoolParams|DUMMYUNIONNAME.SecurePoolParams]]
- [[POOL_EXTENDED_PARAMETER.DUMMYUNIONNAME.PreferredNode|DUMMYUNIONNAME.PreferredNode]] — 선호 NUMA 노드

## 출처

- Microsoft Learn: [POOL_EXTENDED_PARAMETER](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-pool_extended_parameter)
