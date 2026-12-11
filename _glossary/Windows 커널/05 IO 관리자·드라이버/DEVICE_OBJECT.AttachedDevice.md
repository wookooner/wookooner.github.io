---
title: "DEVICE_OBJECT.AttachedDevice"
ko: "바로 위에 부착된 장치 객체"
kind: "field"
aliases: []
summary: "이 장치 객체 위에 붙어 있는 장치 객체를 가리킨다."
defined_in: "DEVICE_OBJECT 구조체의 멤버"
related: ["[[DEVICE_OBJECT]]"]
status: "draft"
---

## 어떻게 쓰이나

이 장치 객체 위에 붙어 있는 장치 객체를 가리킨다.

## 헷갈리는 점

같은 드라이버 소유 장치들의 NextDevice 연결과 방향·의미가 다르다.

## 확인 방법

[DEVICE_OBJECT (wdm.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_device_object)에서 구성원 표의 `AttachedDevice` 표기를 확인한다.
