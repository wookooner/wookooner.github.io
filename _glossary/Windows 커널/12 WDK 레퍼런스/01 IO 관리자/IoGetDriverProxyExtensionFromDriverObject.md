---
title: "IoGetDriverProxyExtensionFromDriverObject"
ko: "드라이버 프록시 확장 조회"
kind: function
summary: "드라이버 객체가 소유한 DriverProxy 확장을 가져온다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[IoCreateDriverProxyExtension]]", "[[IoRegisterDriverProxyEndpoints]]", "[[DRIVER_OBJECT]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetdriverproxyextensionfromdriverobject"
---

## 공식 설명

> Gets the DriverProxy extension owned by a driver object.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DriverObject` | in |  |  |

## 반환값

IoGetDriverProxyExtensionFromDriverObject returns a pointer to the DriverProxy extension owned by the specified driver object, or NULL if the driver object does not have an associated DriverProxy extension.

## 출처

- Microsoft Learn: [IoGetDriverProxyExtensionFromDriverObject](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetdriverproxyextensionfromdriverobject)
