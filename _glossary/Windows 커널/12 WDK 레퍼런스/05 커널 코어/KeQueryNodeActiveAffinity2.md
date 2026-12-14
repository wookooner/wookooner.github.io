---
title: "KeQueryNodeActiveAffinity2"
ko: "노드 멀티 그룹 선호도 반환"
kind: function
summary: "이 루틴은 지정한 NUMA 노드의 현재 멀티 그룹 프로세서 선호도를 반환한다."
defined_in: "wdm.h"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[KeQueryNodeActiveAffinity]]", "[[KeQueryNodeActiveProcessorCount]]", "[[KeQueryLogicalProcessorRelationship]]", "[[STATUS_BUFFER_TOO_SMALL]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kequerynodeactiveaffinity2"
---

## 공식 설명

> This routine returns the current multi-group processor affinity of the given NUMA node.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `NodeNumber` | in | Supplies the node number of the node to query. |  |
| `GroupAffinities` | out | Supplies a pointer to an array of GROUP_AFFINITY structures that upon success receive a group number and the affinity mask of the identified group. |  |
| `GroupAffinitiesCount` | in | A value of type USHORT that specifies the number of elements in the group affinities array. | [[STATUS_BUFFER_TOO_SMALL]] |
| `GroupAffinitiesRequired` | out | A pointer to a value of type USHORT that receives the number of group affinities required to represent the node affinity. |  |

## 반환값

STATUS_SUCCESS if the node affinity was queried successfully.

## 출처

- Microsoft Learn: [KeQueryNodeActiveAffinity2](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kequerynodeactiveaffinity2)
