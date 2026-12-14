---
title: "PsReplaceSiloContext"
ko: "Silo 컨텍스트 교체"
kind: function
summary: "이 루틴은 Silo에 객체를 삽입한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psreplacesilocontext"
---

## 공식 설명

> This routine inserts an object in a Silo.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| 최소 지원 | Windows 10, version 1607 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Silo` | in | A pointer to a silo. |  |
| `ContextSlot` | in | A slot allocated by the PsAllocSiloContextSlot routine. |  |
| `NewSiloContext` | in | A pointer to the object created by the PsCreateSiloContext routine. |  |
| `OldSiloContext` | optional | A pointer to a caller-allocated variable that receives the address of the existing object. |  |

## 반환값

The following NT status codes are returned.

## 출처

- Microsoft Learn: [PsReplaceSiloContext](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psreplacesilocontext)
