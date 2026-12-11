---
title: "WDF_DRIVER_CONFIG_INIT"
ko: "드라이버 설정 초기화 매크로"
kind: "constant"
aliases: []
summary: "드라이버 생성에 넘길 설정을 초기화하면서 장치 추가 콜백을 지정한다."
defined_in: "wdfdriver.h · WDF 드라이버 초기화"
related: ["[[WDF_DRIVER_CONFIG]]", "[[WdfDriverCreate]]", "[[EchoEvtDeviceAdd]]"]
status: "draft"
---

## 어떻게 쓰이나

Echo의 DriverEntry에서 이 매크로에 설정 구조체의 주소와 장치 추가 콜백을 넘긴다. 이어지는 WdfDriverCreate 호출에는 이렇게 준비한 설정이 들어간다. 매크로 대입과 프레임워크의 실제 콜백 호출을 따로 읽는다.

## 헷갈리는 점

이 매크로를 호출한 시점에 장치 추가 콜백이 실행되는 것은 아니다.

## 확인 방법

[DriverEntry for WDF Drivers Routine - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/wdf/driverentry-for-kmdf-drivers)에서 `WDF_DRIVER_CONFIG_INIT` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfdriver/nf-wdfdriver-wdf_driver_config_init).
