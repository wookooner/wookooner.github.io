---
title: "RtlDestroyHeap"
ko: "힙 객체 제거"
kind: function
summary: "RtlDestroyHeap 루틴은 지정한 힙 객체를 제거한다. RtlDestroyHeap는 프라이빗 힙 객체의 모든 페이지를 디커밋하고 해제하며 힙에 대한 핸들을 무효화한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtldestroyheap"
---

## 공식 설명

> The RtlDestroyHeap routine destroys the specified heap object. RtlDestroyHeap decommits and releases all the pages of a private heap object, and it invalidates the handle to the heap.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | < DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows XP |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `HeapHandle` | in | Handle for the heap to be destroyed. |  |

## 반환값

If the call to RtlDestroyHeap succeeds, the return value is a NULL pointer.

## 출처

- Microsoft Learn: [RtlDestroyHeap](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtldestroyheap)
