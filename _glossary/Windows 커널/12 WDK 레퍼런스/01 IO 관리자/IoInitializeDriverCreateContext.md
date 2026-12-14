---
title: "IoInitializeDriverCreateContext"
ko: "드라이버 생성 컨텍스트 초기화"
kind: function
summary: "IoInitializeDriverCreateContext 루틴은 호출자가 할당한 IO_DRIVER_CREATE_CONTEXT 형식 변수를 초기화한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioinitializedrivercreatecontext"
---

## 공식 설명

> The IoInitializeDriverCreateContext routine initializes a caller-allocated variable of type IO_DRIVER_CREATE_CONTEXT.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | See Remarks section. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DriverContext` |  |  |  |

## 출처

- Microsoft Learn: [IoInitializeDriverCreateContext](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioinitializedrivercreatecontext)
