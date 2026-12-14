---
title: "EX_POOL_PRIORITY.HighPoolPriority"
ko: "높은 풀 우선순위"
kind: constant
summary: "시스템 리소스가 소진된 경우가 아니라면 매핑 요청이 실패하는 것이 드라이버에 허용되지 않을 때 사용해야 한다."
defined_in: "EX_POOL_PRIORITY의 값 (wdm.h)"
related: ["[[EX_POOL_PRIORITY]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ne-wdm-ex_pool_priority"
---

## 공식 설명

> Should be used when it is unacceptable to the driver for the mapping request to fail unless the system is out of resources.

- 소속: [[EX_POOL_PRIORITY]] (`wdm.h`)

## 출처

- Microsoft Learn: [EX_POOL_PRIORITY](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ne-wdm-ex_pool_priority)
