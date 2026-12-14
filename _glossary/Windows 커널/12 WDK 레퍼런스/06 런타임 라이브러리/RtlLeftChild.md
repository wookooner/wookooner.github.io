---
title: "RtlLeftChild"
ko: "왼쪽 자식 노드 반환"
kind: function
summary: "RtlLeftChild 루틴은 지정한 splay 링크 노드의 왼쪽 자식에 대한 포인터를 반환한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlleftchild"
---

## 공식 설명

> The RtlLeftChild routine returns a pointer to the left child of the specified splay link node.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | See Remarks section. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Links` | in | Pointer to the node whose left child is to be returned. |  |

## 출처

- Microsoft Learn: [RtlLeftChild](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlleftchild)
