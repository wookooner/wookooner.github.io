---
title: "IoGetDriverProxyEndpointWrapper"
ko: "엔드포인트 래퍼 조회(ID)"
kind: function
summary: "함수 ID로 엔드포인트 함수의 래퍼를 가져온다. 이 함수는 사용 중단되었다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[IoGetDriverProxyWrapperFromEndpoint]]", "[[IoRegisterDriverProxyEndpoints]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetdriverproxyendpointwrapper"
---

## 공식 설명

> Gets the wrapper for an endpoint function by function ID. This function is deprecated.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DriverProxyExtension` | in |  |  |
| `FunctionId` | in |  |  |

## 반환값

IoGetDriverProxyEndpointWrapper returns a pointer to the endpoint wrapper function, or NULL if the specified function ID could not be found.

## 출처

- Microsoft Learn: [IoGetDriverProxyEndpointWrapper](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetdriverproxyendpointwrapper)
