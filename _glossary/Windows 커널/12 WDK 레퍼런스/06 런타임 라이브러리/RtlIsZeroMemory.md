---
title: "RtlIsZeroMemory"
ko: "메모리 블록 전체 0 확인"
kind: function
summary: "이 루틴은 정렬되지 않은 메모리 블록이 모두 0인지 확인한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtliszeromemory"
---

## 공식 설명

> This routine checks if a block of unaligned memory is all zero.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| 최소 지원 | Windows 10, version 2004 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Buffer` |  |  |  |
| `Length` |  |  |  |

## 반환값

This function returns TRUE if the memory is all zero and FALSE otherwise.

## 출처

- Microsoft Learn: [RtlIsZeroMemory](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtliszeromemory)
