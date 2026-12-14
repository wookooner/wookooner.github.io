---
title: "RtlSubtreeSuccessor"
ko: "서브트리 후속 노드 반환"
kind: function
summary: "RtlSubtreeSuccessor 루틴은 해당 노드를 루트로 하는 서브트리 내에서 지정한 노드의 후속 노드에 대한 포인터를 반환한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlsubtreesuccessor"
---

## 공식 설명

> The RtlSubtreeSuccessor routine returns a pointer to the successor of the specified node within the subtree that is rooted at that node.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | See Remarks section. |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | This routine is available on Microsoft Windows 2000 and later. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Links` | in | A pointer to the node. |  |

## 반환값

RtlSubtreeSuccessor returns a pointer to the subtree successor of the node at Links, or NULL if the given node has no subtree successor.

## 출처

- Microsoft Learn: [RtlSubtreeSuccessor](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlsubtreesuccessor)
