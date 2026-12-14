---
title: "RtlIsRoot"
ko: "노드가 루트인지 확인"
kind: function
summary: "RtlIsRoot 루틴은 지정한 노드가 splay 링크 트리의 루트 노드인지 판별한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlisroot"
---

## 공식 설명

> The RtlIsRoot routine determines whether the specified node is the root node of a splay link tree.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | See Remarks section. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Links` | in | Pointer to the node. |  |

## 출처

- Microsoft Learn: [RtlIsRoot](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlisroot)
