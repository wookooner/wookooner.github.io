---
title: "PshedFreeMemory"
ko: "PSHED 메모리 해제"
kind: function
summary: "PshedFreeMemory 함수는 PshedAllocateMemory 함수를 호출하여 이전에 할당된 메모리 블록을 해제한다."
defined_in: "ntddk.h · Pshed.dll"
decl: ntddk
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pshedfreememory"
---

## 공식 설명

> The PshedFreeMemory function frees a block of memory that was previously allocated by calling the PshedAllocateMemory function.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | Pshed.lib · Pshed.dll |
| 최소 지원 | Supported in Windows Server 2008, Windows Vista SP1, and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Address` | in | A pointer to the block of memory being freed. |  |

## 반환값

None

## 출처

- Microsoft Learn: [PshedFreeMemory](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pshedfreememory)
