---
title: "RtlParent"
ko: "부모 노드 반환"
kind: function
summary: "RtlParent 루틴은 splay 링크 트리에서 지정한 노드의 부모에 대한 포인터를 반환한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlparent"
---

## 공식 설명

> The RtlParent routine returns a pointer to the parent of the specified node in a splay link tree.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | See Remarks section. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Links` | in | Pointer to the node. |  |

## 출처

- Microsoft Learn: [RtlParent](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlparent)
