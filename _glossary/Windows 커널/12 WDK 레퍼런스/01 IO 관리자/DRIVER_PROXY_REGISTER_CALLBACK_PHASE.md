---
title: "DRIVER_PROXY_REGISTER_CALLBACK_PHASE"
ko: "프록시 등록 콜백 단계"
kind: type
summary: "DriverProxy 등록 콜백이 호출될 수 있는 단계를 정의한다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[DRIVER_PROXY_REGISTER_CALLBACK]]", "[[IoRegisterDriverProxyEndpoints]]", "[[DRIVER_PROXY_ENDPOINT_INFORMATION]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ne-wdm-driver_proxy_register_callback_phase"
---

## 공식 설명

> Defines the phases during which a DriverProxy register callback can be invoked.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 값

- [[DRIVER_PROXY_REGISTER_CALLBACK_PHASE.DriverProxyRegisterCallbackPreProcess|DriverProxyRegisterCallbackPreProcess]] — 사전 처리 단계
- [[DRIVER_PROXY_REGISTER_CALLBACK_PHASE.DriverProxyRegisterCallbackProxyStalled|DriverProxyRegisterCallbackProxyStalled]] — 프록시 지연 단계
- [[DRIVER_PROXY_REGISTER_CALLBACK_PHASE.DriverProxyRegisterCallbackPostProcess|DriverProxyRegisterCallbackPostProcess]] — 사후 처리 단계
- [[DRIVER_PROXY_REGISTER_CALLBACK_PHASE.DriverProxyRegisterCallbackMax|DriverProxyRegisterCallbackMax]] — 열거형 최댓값

## 출처

- Microsoft Learn: [DRIVER_PROXY_REGISTER_CALLBACK_PHASE](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ne-wdm-driver_proxy_register_callback_phase)
