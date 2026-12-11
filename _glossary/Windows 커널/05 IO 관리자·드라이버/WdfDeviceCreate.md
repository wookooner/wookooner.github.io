---
title: "WdfDeviceCreate"
ko: "프레임워크 장치 생성"
kind: "function"
aliases: []
summary: "초기화 객체를 바탕으로 프레임워크 장치 객체를 생성한다."
defined_in: "WDF 장치·드라이버 API"
related: ["[[WDF]]"]
status: "draft"
---

## 어떻게 쓰이나

초기화 객체를 바탕으로 프레임워크 장치 객체를 생성한다.

## 헷갈리는 점

초기화 정보의 포인터와 반환되는 장치 핸들의 타입을 구별한다.

## 확인 방법

[Components of a Simple WDF Driver - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/wdf/components-of-a-simple-kmdf-driver)에서 `WdfDeviceCreate` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfdevice/nf-wdfdevice-wdfdevicecreate).
