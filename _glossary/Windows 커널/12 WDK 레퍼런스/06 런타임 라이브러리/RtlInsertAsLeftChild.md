---
title: "RtlInsertAsLeftChild"
ko: "왼쪽 자식으로 삽입"
kind: function
summary: "RtlInsertAsLeftChild 루틴은 스플레이 링크 노드를 지정한 노드의 왼쪽 자식으로 트리에 삽입한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlinsertasleftchild"
---

## 공식 설명

> The RtlInsertAsLeftChild routine inserts a splay link node into the tree as the left child of the specified node.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | See Remarks section. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ParentLinks` | in | Pointer to the node in the tree at which ChildLinks should be inserted as the left child. |  |
| `ChildLinks` | in | Pointer to the splay link node to be inserted into the tree. |  |

## 출처

- Microsoft Learn: [RtlInsertAsLeftChild](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlinsertasleftchild)
