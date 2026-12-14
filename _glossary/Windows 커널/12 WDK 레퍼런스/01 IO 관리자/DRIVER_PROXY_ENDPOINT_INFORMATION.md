---
title: "DRIVER_PROXY_ENDPOINT_INFORMATION"
ko: "DriverProxy 엔드포인트 정보"
kind: struct
summary: "핫스왑 시스템에 등록하기 위한 DriverProxy 엔드포인트 함수에 대한 정보를 담는다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[IoRegisterDriverProxyEndpoints]]", "[[DRIVER_PROXY_ENDPOINT_FUNCTION]]", "[[DRIVER_PROXY_REGISTER_CALLBACK]]", "[[IoCreateDriverProxyExtension]]", "[[IoGetDriverProxyEndpointWrapper]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-driver_proxy_endpoint_information"
---

## 공식 설명

> Contains information about a DriverProxy endpoint function for registration with the hot-swap system.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 필드

- [[DRIVER_PROXY_ENDPOINT_INFORMATION.Id|Id]] — 엔드포인트 식별자
- [[DRIVER_PROXY_ENDPOINT_INFORMATION.EndpointFunction|EndpointFunction]] — 등록할 엔드포인트 함수
- [[DRIVER_PROXY_ENDPOINT_INFORMATION.ParameterCount|ParameterCount]] — 매개변수 수

## 출처

- Microsoft Learn: [DRIVER_PROXY_ENDPOINT_INFORMATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-driver_proxy_endpoint_information)
