---
title: "RtlInsertAsRightChild"
ko: "오른쪽 자식으로 삽입"
kind: function
summary: "RtlInsertAsRightChild 루틴은 주어진 스플레이 링크를 해당 트리의 주어진 노드의 오른쪽 자식으로 삽입한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlinsertasrightchild"
---

## 공식 설명

> The RtlInsertAsRightChild routine inserts a given splay link into the tree as the right child of a given node in that tree.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | See Remarks section. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ParentLinks` | in | Pointer to the node in the tree at which ChildLinks should be inserted as the right child. |  |
| `ChildLinks` | in | Pointer to the splay link node to be inserted into the tree. |  |

## 출처

- Microsoft Learn: [RtlInsertAsRightChild](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlinsertasrightchild)
