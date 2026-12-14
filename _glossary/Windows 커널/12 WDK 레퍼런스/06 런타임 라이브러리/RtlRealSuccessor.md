---
title: "RtlRealSuccessor"
ko: "후속 노드 반환"
kind: function
summary: "RtlRealSuccessor 루틴은 splay 링크 트리에서 지정한 노드의 후속 노드에 대한 포인터를 반환한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlrealsuccessor"
---

## 공식 설명

> The RtlRealSuccessor routine returns a pointer to the successor of the specified node in the splay link tree.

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

RtlRealSuccessor returns a pointer to the successor of the node at Links, or NULL if the node has no successor.

## 출처

- Microsoft Learn: [RtlRealSuccessor](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlrealsuccessor)
