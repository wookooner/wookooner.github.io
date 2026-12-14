---
title: "ExAllocatePoolPriorityUninitialized"
ko: "풀 우선순위 할당(미초기화)"
kind: function
summary: "ExAllocatePoolPriorityUninitialized는 지정한 유형의 풀 메모리를 할당한다. 이 루틴은 ExAllocatePoolWithTagPriority의 래퍼이자 대체 옵션이다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Memory Manager]]"
related: ["[[ExAllocatePoolWithTagPriority]]", "[[ExAllocatePoolPriorityZero]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exallocatepoolpriorityuninitialized"
---

## 공식 설명

> ExAllocatePoolPriorityUninitialized allocates pool memory of the specified type. This routine is a wrapper and replacement option for ExAllocatePoolWithTagPriority.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Requires WDK for Windows 10, version 2004. Targets Windows 7 and later versions of the Windows operating system. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `PoolType` |  | You can modify the enumeration value by performing a bitwise-OR with the POOL_RAISE_IF_ALLOCATION_FAILURE flag defined in wdm.h. |  |
| `NumberOfBytes` |  |  |  |
| `Tag` |  |  |  |
| `Priority` |  |  |  |

## 반환값

ExAllocatePoolPriorityUninitialized returns NULL if there is insufficient memory in the free pool to satisfy the request unless POOL_RAISE_IF_ALLOCATION_FAILURE is specified.

## 출처

- Microsoft Learn: [ExAllocatePoolPriorityUninitialized](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exallocatepoolpriorityuninitialized)
