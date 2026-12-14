---
title: "PshedAllocateMemory"
ko: "PSHED 메모리 할당"
kind: function
summary: "PshedAllocateMemory 함수는 비페이지 풀에서 메모리 블록을 할당한다."
defined_in: "ntddk.h · Pshed.dll"
decl: ntddk
module: "[[Process Manager]]"
related: ["[[PshedFreeMemory]]", "[[ExAllocatePoolUninitialized]]", "[[ExAllocatePoolZero]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pshedallocatememory"
---

## 공식 설명

> The PshedAllocateMemory function allocates a block of memory from the nonpaged pool.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | Pshed.lib · Pshed.dll |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Size` | in | The size, in bytes, of the block of memory being allocated. |  |

## 반환값

PshedAllocateMemory returns a pointer to an initialized (nonzero) block of memory from the nonpaged pool or NULL if the memory allocation fails.

## 출처

- Microsoft Learn: [PshedAllocateMemory](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pshedallocatememory)
