---
title: "KeQueryNodeActiveProcessorCount"
ko: "노드 활성 프로세서 수 반환"
kind: function
summary: "이 루틴은 지정한 NUMA 노드에서 모든 그룹에 걸친 활성 프로세서 수를 반환한다."
defined_in: "wdm.h"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[KeQueryNodeActiveAffinity2]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kequerynodeactiveprocessorcount"
---

## 공식 설명

> This routine returns the number of active processors in the given NUMA node across all groups.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `NodeNumber` | in | A value of type USHORT that specifies the node number of the node to query. |  |

## 반환값

Returns a ULONG value specifying the number of active processors in the specified NUMA node or zero if an invalid node number was specified.

## 출처

- Microsoft Learn: [KeQueryNodeActiveProcessorCount](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kequerynodeactiveprocessorcount)
