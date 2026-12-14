---
title: "PsGetSiloContext"
ko: "Silo 컨텍스트 조회"
kind: function
summary: "이 루틴은 지정한 silo와 슬롯에서 silo 컨텍스트를 가져온다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetsilocontext"
---

## 공식 설명

> This routine retrieves the silo context from the specified silo and slot.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| 최소 지원 | Windows 10, version 1607 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Silo` | in | The silo where the silo context is to exist. |  |
| `ContextSlot` | in | The slot where the silo context is to exist. |  |
| `ReturnedSiloContext` |  |  |  |

## 반환값

The following NT status codes are returned.

## 출처

- Microsoft Learn: [PsGetSiloContext](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetsilocontext)
