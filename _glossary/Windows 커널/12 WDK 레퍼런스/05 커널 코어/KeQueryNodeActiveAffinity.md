---
title: "KeQueryNodeActiveAffinity"
ko: "노드 프로세서 선호도 조회"
kind: function
summary: "KeQueryNodeActiveAffinity 루틴은 NUMA(non-uniform memory access) 아키텍처 멀티프로세서 시스템에서 지정한 노드의 현재 프로세서 선호도를 가져온다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[KeQueryNodeActiveAffinity2]]", "[[KeQueryLogicalProcessorRelationship]]", "[[KeQueryHighestNodeNumber]]", "[[KeQueryMaximumProcessorCountEx]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kequerynodeactiveaffinity"
---

## 공식 설명

> The KeQueryNodeActiveAffinity routine gets the current processor affinity of a specified node in a multiprocessor system that has a non-uniform memory access (NUMA) architecture.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows 7 and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `NodeNumber` | in | The node number. | [[KeQueryHighestNodeNumber]] |
| `Affinity` | out, optional | A pointer to a caller-allocated buffer into which the routine writes a GROUP_AFFINITY structure. | [[KeQueryNodeActiveAffinity2]] |
| `Count` | out, optional | A pointer to a location into which the routine writes the number of active processors that are represented in the node affinity mask that is pointed to by *Affinity*. |  |

## 출처

- Microsoft Learn: [KeQueryNodeActiveAffinity](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kequerynodeactiveaffinity)
