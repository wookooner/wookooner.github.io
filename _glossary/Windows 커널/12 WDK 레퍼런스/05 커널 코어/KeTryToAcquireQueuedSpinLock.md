---
title: "KeTryToAcquireQueuedSpinLock"
ko: "큐 스핀 락 획득 시도(내부용)"
kind: function
summary: "Microsoft는 KeTryToAcquireQueuedSpinLock 함수를 내부 전용으로 예약해 두었으며, 코드에서 사용하지 말아야 한다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ketrytoacquirequeuedspinlock"
---

## 공식 설명

> Microsoft reserves the KeTryToAcquireQueuedSpinLock function for internal use only. Don't use this function in your code.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Number` |  |  |  |
| `OldIrql` |  |  |  |

## 반환값

Reserved.

## 출처

- Microsoft Learn: [KeTryToAcquireQueuedSpinLock](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ketrytoacquirequeuedspinlock)
