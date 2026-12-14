---
title: "DRIVER_PROXY_FEATURE_FLAGS"
ko: "DriverProxy 기능 플래그"
kind: struct
summary: "DriverProxy 기능의 사용 가능 여부와 상태를 나타내는 기능 플래그를 담는다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[IoGetDriverProxyFeatures]]", "[[IoCreateDriverProxyExtension]]", "[[IoRegisterDriverProxyEndpoints]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-driver_proxy_feature_flags"
---

## 공식 설명

> Contains feature flags that indicate DriverProxy functionality availability and status.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 필드

- [[DRIVER_PROXY_FEATURE_FLAGS.AsUlong|AsUlong]] — 전체 기능 플래그
- [[DRIVER_PROXY_FEATURE_FLAGS.Enabled|Enabled]] — DriverProxy 사용 여부
- [[DRIVER_PROXY_FEATURE_FLAGS.Reserved|Reserved]] — 향후 사용 예약

## 출처

- Microsoft Learn: [DRIVER_PROXY_FEATURE_FLAGS](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-driver_proxy_feature_flags)
