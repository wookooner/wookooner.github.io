---
title: "PsInsertPermanentSiloContext"
ko: "영구 Silo 컨텍스트 삽입"
kind: function
summary: "이 루틴은 Silo의 빈 슬롯에 객체를 삽입한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psinsertpermanentsilocontext"
---

## 공식 설명

> This routine inserts an object in an empty slot in a Silo.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| 최소 지원 | Windows 10, version 1607 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Silo` | in | The silo in which the object is to be inserted. |  |
| `ContextSlot` | in | The slot in which the object is to be inserted. |  |
| `SiloContext` | in | The object to be inserted, created by the PsCreateSiloContext routine. |  |

## 반환값

The following NT status codes are returned.

## 출처

- Microsoft Learn: [PsInsertPermanentSiloContext](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psinsertpermanentsilocontext)
