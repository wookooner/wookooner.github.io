---
title: "IoGetDriverProxyWrapperFromEndpoint"
ko: "엔드포인트 래퍼 조회(매크로)"
kind: function
summary: "엔드포인트 함수 포인터를 사용하여 엔드포인트 함수의 래퍼를 가져온다(매크로)."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[IofGetDriverProxyWrapperFromEndpoint]]", "[[IoCreateDriverProxyExtension]]", "[[DRIVER_PROXY_ENDPOINT_FUNCTION]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetdriverproxywrapperfromendpoint"
---

## 공식 설명

> Gets the wrapper for an endpoint function using the endpoint function pointer (macro).

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DriverProxyExtension` | in |  |  |
| `Endpoint` | in |  |  |
| `Wrapper` | out |  |  |

## 출처

- Microsoft Learn: [IoGetDriverProxyWrapperFromEndpoint](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetdriverproxywrapperfromendpoint)
