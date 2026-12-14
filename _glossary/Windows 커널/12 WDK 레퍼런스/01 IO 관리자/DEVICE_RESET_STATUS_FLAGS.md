---
title: "DEVICE_RESET_STATUS_FLAGS"
ko: "장치 재설정 상태 플래그"
kind: struct
summary: "이 항목은 DEVICE_RESET_STATUS_FLAGS 공용체를 설명한다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-device_reset_status_flags"
---

## 공식 설명

> This topic describes the DEVICE_RESET_STATUS_FLAGS union.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Windows 11, version 22H2 |

## 필드

- [[DEVICE_RESET_STATUS_FLAGS.u|u]] — u 구조체
- [[DEVICE_RESET_STATUS_FLAGS.u.KeepStackReset|u.KeepStackReset]] — KeepStackReset 멤버
- [[DEVICE_RESET_STATUS_FLAGS.u.RecoveringFromBusError|u.RecoveringFromBusError]] — RecoveringFromBusError 멤버
- [[DEVICE_RESET_STATUS_FLAGS.u.Reserved|u.Reserved]] — 향후 사용 예약
- [[DEVICE_RESET_STATUS_FLAGS.AsUlonglong|AsUlonglong]] — AsUlonglong 멤버

## 출처

- Microsoft Learn: [DEVICE_RESET_STATUS_FLAGS](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-device_reset_status_flags)
