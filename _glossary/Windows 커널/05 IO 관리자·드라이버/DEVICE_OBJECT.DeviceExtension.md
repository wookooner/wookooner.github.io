---
title: "DEVICE_OBJECT.DeviceExtension"
ko: "장치별 확장 영역"
kind: "field"
aliases: ["DEVICE_OBJECT->DeviceExtension", "DeviceExtension"]
summary: "이 장치 인스턴스에 대해 드라이버가 사용하는 추가 상태 영역을 가리킨다."
defined_in: "DEVICE_OBJECT 구조체의 멤버"
related: ["[[DEVICE_OBJECT]]"]
status: "draft"
autolink: false
---

## 어떻게 쓰이나

이 장치 인스턴스에 대해 드라이버가 사용하는 추가 상태 영역을 가리킨다.

## 헷갈리는 점

드라이버 전체가 공유하는 전역 상태와 구분한다.

## 확인 방법

[DEVICE_OBJECT (wdm.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_device_object)에서 구성원 표의 `DeviceExtension` 표기를 확인한다.
