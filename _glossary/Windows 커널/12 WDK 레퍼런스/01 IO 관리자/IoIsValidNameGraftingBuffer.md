---
title: "IoIsValidNameGraftingBuffer"
ko: "이름 접합 버퍼 검증(내부용)"
kind: function
summary: "Microsoft는 IoIsValidNameGraftingBuffer 함수를 내부 전용으로 예약해 두었으며, 코드에서 사용하지 말아야 한다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ioisvalidnamegraftingbuffer"
---

## 공식 설명

> Microsoft reserves the IoIsValidNameGraftingBuffer function for internal use only. Don't use this function in your code.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Irp` |  |  |  |
| `ReparseBuffer` |  |  |  |

## 반환값

Reserved.

## 출처

- Microsoft Learn: [IoIsValidNameGraftingBuffer](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ioisvalidnamegraftingbuffer)
