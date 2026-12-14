---
title: "RTL_HEAP_COMMIT_ROUTINE"
ko: "힙 커밋 콜백 루틴"
kind: function
summary: "RTL_HEAP_COMMIT_ROUTINE 콜백 루틴에 대해 설명한다."
defined_in: "각 드라이버가 구현 (프로토타입: ntifs.h)"
decl: driver_impl
module: "[[Run-Time Library]]"
related: ["[[RtlCreateHeap]]", "[[RTL_HEAP_PARAMETERS]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nc-ntifs-rtl_heap_commit_routine"
---

## 공식 설명

> Learn more about the RTL_HEAP_COMMIT_ROUTINE callback routine.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| 최소 지원 | Windows XP |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Base` |  |  |  |
| `CommitAddress` |  |  |  |
| `CommitSize` |  |  |  |

## 반환값

RTL_HEAP_COMMIT_ROUTINE returns STATUS_SUCCESS or an appropriate error status.

## 출처

- Microsoft Learn: [RTL_HEAP_COMMIT_ROUTINE](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nc-ntifs-rtl_heap_commit_routine)
