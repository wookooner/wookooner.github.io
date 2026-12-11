---
title: "EchoEvtDeviceAdd"
ko: "Echo 장치 추가 콜백"
kind: "function"
aliases: []
summary: "Echo 샘플이 PnP 장치 추가 이벤트를 받도록 등록한 함수다."
defined_in: "Echo KMDF · AutoSync/driver.c"
related: ["[[DriverEntry]]", "[[WdfDriverCreate]]", "[[KMDF]]"]
status: "draft"
---

## 어떻게 쓰이나

드라이버 초기화 시 주소가 등록되고, 장치 추가 시 프레임워크가 이 함수를 호출한다. 실제 장치 구성은 EchoDeviceCreate에 맡긴다.

## 헷갈리는 점

등록하는 줄과 콜백이 실행되는 시점은 다르다.

## 확인 방법

driver.c에서 주소를 전달하는 곳과 함수의 정의를 각각 찾는다. [원문 확인](https://github.com/microsoft/Windows-driver-samples/blob/bc620750290b6bd463a8168ade5e54255ab9cac7/general/echo/kmdf/driver/AutoSync/driver.c)
