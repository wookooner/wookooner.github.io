---
title: "DRIVER_PROXY_REGISTER_CALLBACK"
ko: "프록시 등록 콜백"
kind: function
summary: "DriverProxy 엔드포인트 등록의 여러 단계 중에 호출되는 콜백 루틴을 정의한다."
defined_in: "각 드라이버가 구현 (프로토타입: wdm.h)"
decl: driver_impl
module: "[[I/O Manager]]"
related: ["[[IoRegisterDriverProxyEndpoints]]", "[[DRIVER_PROXY_REGISTER_CALLBACK_PHASE]]", "[[DRIVER_PROXY_ENDPOINT_INFORMATION]]", "[[IoCreateDriverProxyExtension]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-driver_proxy_register_callback"
---

## 공식 설명

> Defines a callback routine that is invoked during different phases of DriverProxy endpoint registration.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Phase` | in |  |  |
| `Context` | in, optional |  |  |

## 반환값

DRIVER_PROXY_REGISTER_CALLBACK returns one of the following NTSTATUS values: | Return code | Description | |-------------|-------------| | STATUS_SUCCESS | The callback completed successfully.

## 출처

- Microsoft Learn: [DRIVER_PROXY_REGISTER_CALLBACK](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-driver_proxy_register_callback)
