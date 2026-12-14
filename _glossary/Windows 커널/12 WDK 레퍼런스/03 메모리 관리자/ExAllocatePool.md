---
title: "ExAllocatePool"
ko: "풀 메모리 할당 (구식)"
kind: function
summary: "구식 루틴으로 기존 바이너리 호환용으로만 내보내진다. 대신 ExAllocatePoolWithTag를 쓴다. 풀 메모리를 할당한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Memory Manager]]"
related: ["[[ExAllocatePoolWithTag]]", "[[ExFreePool]]", "[[ExAllocatePool2]]", "[[ExAllocatePoolZero]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exallocatepool"
---

## 공식 설명

> The ExAllocatePool routine is obsolete, and is exported only for existing binaries. Use ExAllocatePoolWithTag instead. ExAllocatePool allocates pool memory.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Obsolete. This routine is exported only for existing binaries. Use ExAllocatePoolWithTag instead. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `PoolType` | in | Specifies the type of pool memory to allocate. |  |
| `NumberOfBytes` | in | Specifies the number of bytes to allocate. |  |

## 반환값

ExAllocatePool returns NULL if there is insufficient memory in the free pool to satisfy the request.

## 출처

- Microsoft Learn: [ExAllocatePool](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exallocatepool)
