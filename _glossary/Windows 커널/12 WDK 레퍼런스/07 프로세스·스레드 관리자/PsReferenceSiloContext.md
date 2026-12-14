---
title: "PsReferenceSiloContext"
ko: "Silo 컨텍스트 참조 증가"
kind: function
summary: "이 루틴은 객체의 참조 횟수를 증가시킨다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psreferencesilocontext"
---

## 공식 설명

> This routine increments the reference count on the object.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= DISPATCH_LEVEL |
| 최소 지원 | Windows 10, version 1607 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SiloContext` | in | A pointer to the object created by the PsCreateSiloContext routine. |  |

## 출처

- Microsoft Learn: [PsReferenceSiloContext](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psreferencesilocontext)
