---
title: "WDF_DRIVER_CONFIG"
ko: "드라이버 생성 설정"
kind: "struct"
aliases: []
summary: "장치 추가 콜백 등 프레임워크 드라이버를 만들 때 필요한 설정을 담는다."
defined_in: "WDF 초기화"
related: ["[[WdfDriverCreate]]"]
status: "draft"
---

## 어떻게 쓰이나

장치 추가 콜백 등 프레임워크 드라이버를 만들 때 필요한 설정을 담는다.

## 헷갈리는 점

설정을 초기화하는 단계와 실제 드라이버 객체를 생성하는 단계는 다르다.

## 확인 방법

[DriverEntry for WDF Drivers Routine - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/wdf/driverentry-for-kmdf-drivers)에서 `WDF_DRIVER_CONFIG` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfdriver/ns-wdfdriver-_wdf_driver_config).
