---
title: "DEVICE_OBJECT.DriverObject"
ko: "장치 소유 드라이버 객체"
kind: "field"
aliases: []
summary: "이 장치 객체를 생성한 드라이버의 DRIVER_OBJECT를 가리킨다."
defined_in: "DEVICE_OBJECT 구조체의 멤버"
related: ["[[DEVICE_OBJECT]]"]
status: "draft"
---

## 어떻게 쓰이나

이 장치 객체를 생성한 드라이버의 DRIVER_OBJECT를 가리킨다.

## 헷갈리는 점

스택에서 다음으로 호출할 하위 드라이버를 가리키는 필드가 아니다.

## 확인 방법

[DEVICE_OBJECT (wdm.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_device_object)에서 구성원 표의 `DriverObject` 표기를 확인한다.
