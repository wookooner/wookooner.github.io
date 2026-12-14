---
title: "RtlDeleteNoSplay"
ko: "스플레이 없이 노드 삭제"
kind: function
summary: "RtlDeleteNoSplay 루틴은 스플레이 링크 트리에서 지정한 노드를 삭제한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtldeletenosplay"
---

## 공식 설명

> The RtlDeleteNoSplay routine deletes the specified node from the splay link tree.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | See Remarks section. |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Links` | in | A pointer to the node to be deleted. |  |
| `Root` | in, out | A pointer to the caller's pointer to the root node of the splay link tree. |  |

## 반환값

None

## 출처

- Microsoft Learn: [RtlDeleteNoSplay](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtldeletenosplay)
