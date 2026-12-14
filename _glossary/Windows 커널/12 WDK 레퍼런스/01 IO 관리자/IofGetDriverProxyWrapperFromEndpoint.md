---
title: "IofGetDriverProxyWrapperFromEndpoint"
ko: "엔드포인트의 프록시 래퍼 조회"
kind: function
summary: "엔드포인트 함수 포인터를 사용하여 엔드포인트 함수의 래퍼를 가져온다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[IoCreateDriverProxyExtension]]", "[[DRIVER_PROXY_ENDPOINT_FUNCTION]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iofgetdriverproxywrapperfromendpoint"
---

## 공식 설명

> Gets the wrapper for an endpoint function using the endpoint function pointer.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DriverProxyExtension` | in |  |  |
| `Endpoint` | in |  |  |
| `Wrapper` | out |  |  |

## 반환값

IofGetDriverProxyWrapperFromEndpoint returns one of the following NTSTATUS values: | Return code | Description | |-------------|-------------| | STATUS_SUCCESS | The wrapper function was successfully found and returned. | | STATUS_NOT_FOUND | The specified endpoint function was not found in the…

## 출처

- Microsoft Learn: [IofGetDriverProxyWrapperFromEndpoint](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iofgetdriverproxywrapperfromendpoint)
