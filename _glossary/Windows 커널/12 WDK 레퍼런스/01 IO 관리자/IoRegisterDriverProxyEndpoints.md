---
title: "IoRegisterDriverProxyEndpoints"
ko: "프록시 엔드포인트 등록"
kind: function
summary: "핫스왑 기능을 위해 엔드포인트 함수를 DriverProxy 확장에 등록한다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[IoCreateDriverProxyExtension]]", "[[DRIVER_PROXY_ENDPOINT_INFORMATION]]", "[[DRIVER_PROXY_REGISTER_CALLBACK]]", "[[IoGetDriverProxyWrapperFromEndpoint]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioregisterdriverproxyendpoints"
---

## 공식 설명

> Registers endpoint functions to a DriverProxy extension for hot-swappable functionality.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DriverProxyExtension` | in |  |  |
| `EndpointInfo` | in, out |  |  |
| `Count` | in |  |  |
| `PhasedCallback` | in, optional |  |  |
| `Context` | in, optional |  |  |

## 반환값

IoRegisterDriverProxyEndpoints returns one of the following NTSTATUS values: | Return code | Description | |-------------|-------------| | STATUS_SUCCESS | The endpoints were successfully registered. | | STATUS_INSUFFICIENT_RESOURCES | Insufficient memory was available to register the endpoints. |…

## 출처

- Microsoft Learn: [IoRegisterDriverProxyEndpoints](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioregisterdriverproxyendpoints)
