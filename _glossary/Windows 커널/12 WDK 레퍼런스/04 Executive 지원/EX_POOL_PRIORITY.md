---
title: "EX_POOL_PRIORITY"
ko: "풀 할당 우선순위"
kind: type
summary: "EX_POOL_PRIORITY에 대해 더 알아보는 항목이다."
defined_in: "wdm.h"
decl: wdm
module: "[[Executive Support]]"
related: ["[[ExAllocatePoolPriorityZero]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ne-wdm-ex_pool_priority"
---

## 공식 설명

> Learn more about: EX_POOL_PRIORITY

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Windows 10, version 2004 |

## 값

- [[EX_POOL_PRIORITY.LowPoolPriority|LowPoolPriority]] — 낮은 풀 우선순위
- [[EX_POOL_PRIORITY.LowPoolPrioritySpecialPoolOverrun|LowPoolPrioritySpecialPoolOverrun]]
- [[EX_POOL_PRIORITY.LowPoolPrioritySpecialPoolUnderrun|LowPoolPrioritySpecialPoolUnderrun]]
- [[EX_POOL_PRIORITY.NormalPoolPriority|NormalPoolPriority]] — 보통 풀 우선순위
- [[EX_POOL_PRIORITY.NormalPoolPrioritySpecialPoolOverrun|NormalPoolPrioritySpecialPoolOverrun]]
- [[EX_POOL_PRIORITY.NormalPoolPrioritySpecialPoolUnderrun|NormalPoolPrioritySpecialPoolUnderrun]]
- [[EX_POOL_PRIORITY.HighPoolPriority|HighPoolPriority]] — 높은 풀 우선순위
- [[EX_POOL_PRIORITY.HighPoolPrioritySpecialPoolOverrun|HighPoolPrioritySpecialPoolOverrun]]
- [[EX_POOL_PRIORITY.HighPoolPrioritySpecialPoolUnderrun|HighPoolPrioritySpecialPoolUnderrun]]

## 출처

- Microsoft Learn: [EX_POOL_PRIORITY](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ne-wdm-ex_pool_priority)
