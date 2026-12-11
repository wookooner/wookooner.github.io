---
title: "WdfDriverCreate"
ko: "프레임워크 드라이버 객체 생성"
kind: "function"
aliases: []
summary: "드라이버 초기화 정보를 프레임워크에 전달해 WDF 드라이버 객체를 만든다."
defined_in: "wdfdriver.h"
related: ["[[DriverEntry]]", "[[EchoEvtDeviceAdd]]", "[[KMDF]]"]
status: "draft"
---

## 어떻게 쓰이나

Echo의 DriverEntry는 설정에 장치 추가 콜백을 지정한 뒤 이 함수를 호출하고 NTSTATUS를 확인한다.

## 헷갈리는 점

장치 객체나 기본 I/O 큐를 만드는 호출이 아니다.

## 확인 방법

driver.c에서 WDF_DRIVER_CONFIG_INIT의 두 번째 인수와 WdfDriverCreate의 설정 인수를 함께 본다. [원문 확인](https://github.com/microsoft/Windows-driver-samples/blob/bc620750290b6bd463a8168ade5e54255ab9cac7/general/echo/kmdf/driver/AutoSync/driver.c)
