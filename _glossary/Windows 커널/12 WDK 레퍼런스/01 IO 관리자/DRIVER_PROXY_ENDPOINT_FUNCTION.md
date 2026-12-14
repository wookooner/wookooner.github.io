---
title: "DRIVER_PROXY_ENDPOINT_FUNCTION"
ko: "핫스왑 엔드포인트 함수"
kind: function
summary: "DriverProxy 시스템에서 핫스왑 가능한 엔드포인트 함수의 시그니처를 정의한다."
defined_in: "각 드라이버가 구현 (프로토타입: wdm.h)"
decl: driver_impl
module: "[[I/O Manager]]"
related: ["[[IoGetDriverProxyWrapperFromEndpoint]]", "[[IofGetDriverProxyWrapperFromEndpoint]]", "[[IoCreateDriverProxyExtension]]", "[[DRIVER_PROXY_ENDPOINT_INFORMATION]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-driver_proxy_endpoint_function"
---

## 공식 설명

> Defines the function signature for a hot-swappable endpoint function in the DriverProxy system.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Variable |

## 출처

- Microsoft Learn: [DRIVER_PROXY_ENDPOINT_FUNCTION](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-driver_proxy_endpoint_function)
