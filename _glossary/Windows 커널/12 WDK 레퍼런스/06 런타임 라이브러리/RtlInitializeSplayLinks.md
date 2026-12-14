---
title: "RtlInitializeSplayLinks"
ko: "스플레이 링크 노드 초기화"
kind: function
summary: "RtlInitializeSplayLinks 루틴은 스플레이 링크 노드를 초기화한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlinitializesplaylinks"
---

## 공식 설명

> The RtlInitializeSplayLinks routine initializes a splay link node.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | See Remarks section. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Links` | in | Pointer to a caller-allocated buffer, which must be at least sizeof(RTL_SPLAY_LINK), to contain the initialized splay link node. |  |

## 출처

- Microsoft Learn: [RtlInitializeSplayLinks](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlinitializesplaylinks)
