---
title: "AddDevice"
ko: "WDM 장치 추가 루틴"
kind: "function"
aliases: []
summary: "PnP 관리자가 새 장치 인스턴스를 처리하도록 드라이버에 호출하는 루틴이다."
defined_in: "WDM I/O 관리자"
related: ["[[IRP]]"]
status: "draft"
---

## 어떻게 쓰이나

PnP 관리자가 새 장치 인스턴스를 처리하도록 드라이버에 호출하는 루틴이다.

## 헷갈리는 점

DriverEntry 및 WDF 전용 장치 추가 콜백과 구분한다.

## 확인 방법

[DEVICE_OBJECT (wdm.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_device_object)에서 `AddDevice` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nc-wdm-driver_add_device).
