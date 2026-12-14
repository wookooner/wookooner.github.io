---
title: "PsRemoveSiloContext"
ko: "Silo 컨텍스트 제거"
kind: function
summary: "이 루틴은 Silo에 삽입된 객체를 제거한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psremovesilocontext"
---

## 공식 설명

> This routine removes an object that was inserted in the Silo.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| 최소 지원 | Windows 10, version 1607 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Silo` | in | The silo from which the object is to be removed. |  |
| `ContextSlot` | in | A slot allocated by the PsAllocSiloContextSlot routine. |  |
| `RemovedSiloContext` |  |  |  |

## 반환값

The following NT status codes are returned.

## 출처

- Microsoft Learn: [PsRemoveSiloContext](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psremovesilocontext)
