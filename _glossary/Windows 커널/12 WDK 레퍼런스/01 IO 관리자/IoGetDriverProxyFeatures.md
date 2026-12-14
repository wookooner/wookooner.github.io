---
title: "IoGetDriverProxyFeatures"
ko: "DriverProxy 기능 플래그 조회"
kind: function
summary: "현재 시스템과 지정한 드라이버에 대한 DriverProxy 기능 플래그를 가져온다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[DRIVER_PROXY_FEATURE_FLAGS]]", "[[IoCreateDriverProxyExtension]]", "[[IoRegisterDriverProxyEndpoints]]", "[[DRIVER_OBJECT]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetdriverproxyfeatures"
---

## 공식 설명

> Gets the DriverProxy feature flags for the current system and the specified driver.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DriverObject` | in, optional |  |  |
| `Flags` | out |  |  |

## 반환값

This function does not return a value.

## 출처

- Microsoft Learn: [IoGetDriverProxyFeatures](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetdriverproxyfeatures)
