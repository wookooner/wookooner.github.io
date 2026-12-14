---
title: "DEVICE_INTERFACE_CHANGE_NOTIFICATION"
ko: "장치 인터페이스 변경 알림"
kind: struct
summary: "DEVICE_INTERFACE_CHANGE_NOTIFICATION 구조체는 활성화(도착)되거나 비활성화(제거)된 장치 인터페이스를 설명한다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_device_interface_change_notification"
---

## 공식 설명

> The DEVICE_INTERFACE_CHANGE_NOTIFICATION structure describes a device interface that has been enabled (arrived) or disabled (removed).

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 필드

- [[DEVICE_INTERFACE_CHANGE_NOTIFICATION.Version|Version]] — 구조체 버전
- [[DEVICE_INTERFACE_CHANGE_NOTIFICATION.Size|Size]] — 구조체 크기
- [[DEVICE_INTERFACE_CHANGE_NOTIFICATION.Event|Event]] — 이벤트 GUID
- [[DEVICE_INTERFACE_CHANGE_NOTIFICATION.InterfaceClassGuid|InterfaceClassGuid]] — 인터페이스 클래스 GUID
- [[DEVICE_INTERFACE_CHANGE_NOTIFICATION.SymbolicLinkName|SymbolicLinkName]] — 심볼릭 링크 이름

## 출처

- Microsoft Learn: [DEVICE_INTERFACE_CHANGE_NOTIFICATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_device_interface_change_notification)
