---
title: "RtlSplay"
ko: "splay 트리 재균형"
kind: function
summary: "RtlSplay 루틴은 지정한 splay 링크를 중심으로 splay 링크 트리를 재균형(splay)하여 그 링크를 트리의 새 루트로 만든다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlsplay"
---

## 공식 설명

> The RtlSplay routine rebalances, or &#0034;splays,&#0034; a splay link tree around the specified splay link, making that link the new root of the tree.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | See Remarks section. |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Links` | in, out | A pointer to the node that is to become the root node of the rebalanced splay link tree. |  |

## 반환값

RtlSplay returns the Links pointer when it has rebalanced the tree.

## 출처

- Microsoft Learn: [RtlSplay](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlsplay)
