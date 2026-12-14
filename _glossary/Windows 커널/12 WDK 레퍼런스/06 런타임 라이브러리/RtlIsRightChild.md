---
title: "RtlIsRightChild"
ko: "splay 링크가 오른쪽 자식인지 확인"
kind: function
summary: "RtlIsRightChild 루틴은 주어진 splay 링크가 splay 링크 트리 노드의 오른쪽 자식인지 판별한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlisrightchild"
---

## 공식 설명

> The RtlIsRightChild routine determines whether a given splay link is the right child of a node in a splay link tree.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | See Remarks section. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Links` | in | Pointer to the node. |  |

## 출처

- Microsoft Learn: [RtlIsRightChild](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlisrightchild)
