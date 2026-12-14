---
title: "ExAllocatePoolWithTagPriority"
ko: "풀 할당(태그, 우선순위)"
kind: function
summary: "ExAllocatePoolWithTagPriority 루틴은 지정한 유형의 풀 메모리를 할당한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Memory Manager]]"
related: ["[[ExAllocatePoolWithTag]]", "[[ExFreePool]]", "[[ExAllocatePool3]]", "[[EX_POOL_PRIORITY]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exallocatepoolwithtagpriority"
---

## 공식 설명

> The ExAllocatePoolWithTagPriority routine allocates pool memory of the specified type.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `PoolType` | in | The type of pool memory to allocate. |  |
| `NumberOfBytes` | in | The number of bytes to allocate. |  |
| `Tag` | in | The pool tag to use for the allocated memory. | [[ExAllocatePoolWithTag]] |
| `Priority` | in | The priority of this request. | [[EX_POOL_PRIORITY]] |

## 반환값

ExAllocatePoolWithTagPriority returns NULL if there is insufficient memory in the free pool to satisfy the request unless POOL_RAISE_IF_ALLOCATION_FAILURE is specified.

## 출처

- Microsoft Learn: [ExAllocatePoolWithTagPriority](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exallocatepoolwithtagpriority)
