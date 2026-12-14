---
title: "IoWriteKsrPersistentMemory"
ko: "내부용 함수(사용 금지)"
kind: function
summary: "Microsoft는 IoWriteKsrPersistentMemory 함수를 내부 전용으로 예약해 두었으며, 코드에서 이 함수를 사용하지 말아야 한다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iowriteksrpersistentmemory"
---

## 공식 설명

> Microsoft reserves the IoWriteKsrPersistentMemory function for internal use only. Don't use this function in your code.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Windows 10, version 2004 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DataHandle` |  |  |  |
| `Size` |  |  |  |

## 출처

- Microsoft Learn: [IoWriteKsrPersistentMemory](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iowriteksrpersistentmemory)
