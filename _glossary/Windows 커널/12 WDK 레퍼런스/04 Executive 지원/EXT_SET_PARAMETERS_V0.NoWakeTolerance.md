---
title: "EXT_SET_PARAMETERS_V0.NoWakeTolerance"
ko: "깨우기 허용 시간"
kind: field
summary: "타이머가 만료 시간에 도달한 후 프로세서를 깨우기 위해 대기할 수 있는 최대 시간이며, 시스템 시간 단위(100나노초 간격)이다."
defined_in: "EXT_SET_PARAMETERS_V0의 필드 (wdm.h)"
related: ["[[EXT_SET_PARAMETERS_V0]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_ext_set_parameters_v0"
---

## 공식 설명

> The maximum time, in system time units (100-nanosecond intervals), that the timer can wait to wake the processor after the timer reaches its expiration time.

- 소속: [[EXT_SET_PARAMETERS_V0]] (`wdm.h`)

## 출처

- Microsoft Learn: [EXT_SET_PARAMETERS_V0](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_ext_set_parameters_v0)
