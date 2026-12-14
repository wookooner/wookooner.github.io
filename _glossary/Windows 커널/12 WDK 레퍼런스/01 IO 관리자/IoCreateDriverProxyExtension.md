---
title: "IoCreateDriverProxyExtension"
ko: "DriverProxy 확장 생성"
kind: function
summary: "DriverProxy 확장을 할당하고 초기화한다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[IoGetDriverProxyFeatures]]", "[[IoGetDriverProxyWrapperFromEndpoint]]", "[[IoGetDriverProxyExtensionFromDriverObject]]", "[[DRIVER_PROXY_EXTENSION_CREATION_FLAGS]]", "[[DRIVER_OBJECT]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iocreatedriverproxyextension"
---

## 공식 설명

> Allocates and initializes a DriverProxy extension.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `OwningDriverObject` | in, optional |  |  |
| `Flags` | in |  |  |
| `DriverProxyExtension` | out |  |  |

## 반환값

IoCreateDriverProxyExtension returns one of the following NTSTATUS values: | Return code | Description | |-------------|-------------| | STATUS_SUCCESS | The extension was successfully allocated and initialized. | | STATUS_NOT_SUPPORTED | The current system does not support DriverProxy extensions.…

## 출처

- Microsoft Learn: [IoCreateDriverProxyExtension](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iocreatedriverproxyextension)
