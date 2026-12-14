---
title: "EX_POOL_PRIORITY.LowPoolPriority"
ko: "낮은 풀 우선순위"
kind: constant
summary: "시스템 리소스가 부족한 경우 매핑 요청이 실패해도 드라이버에 문제가 없음을 나타낸다."
defined_in: "EX_POOL_PRIORITY의 값 (wdm.h)"
related: ["[[EX_POOL_PRIORITY]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ne-wdm-ex_pool_priority"
---

## 공식 설명

> This setting indicates that it is acceptable to the driver for the mapping request to fail if the system is low on resources.

- 소속: [[EX_POOL_PRIORITY]] (`wdm.h`)

## 출처

- Microsoft Learn: [EX_POOL_PRIORITY](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ne-wdm-ex_pool_priority)
