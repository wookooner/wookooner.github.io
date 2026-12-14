---
title: "RtlRightChild"
ko: "오른쪽 자식 노드 반환"
kind: function
summary: "RtlRightChild 루틴은 지정한 splay 링크 노드의 오른쪽 자식에 대한 포인터를 반환한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlrightchild"
---

## 공식 설명

> The RtlRightChild routine returns a pointer to the right child of the specified splay link node.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | See Remarks section. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Links` | in | Pointer to the node whose right child is to be returned. |  |

## 출처

- Microsoft Learn: [RtlRightChild](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlrightchild)
