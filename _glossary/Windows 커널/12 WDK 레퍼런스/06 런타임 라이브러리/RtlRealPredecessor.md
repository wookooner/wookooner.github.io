---
title: "RtlRealPredecessor"
ko: "선행 노드 반환"
kind: function
summary: "RtlRealPredecessor 루틴은 splay 링크 트리에서 지정한 노드의 선행 노드에 대한 포인터를 반환한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlrealpredecessor"
---

## 공식 설명

> The RtlRealPredecessor routine returns a pointer to the predecessor of the specified node in the splay link tree.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | See Remarks section. |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | This routine is available on Microsoft Windows 2000 and later. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Links` | in | Pointer to the node. |  |

## 반환값

RtlRealPredecessor returns a pointer to the predecessor of the node at Links, or NULL if the node has no predecessor.

## 출처

- Microsoft Learn: [RtlRealPredecessor](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlrealpredecessor)
