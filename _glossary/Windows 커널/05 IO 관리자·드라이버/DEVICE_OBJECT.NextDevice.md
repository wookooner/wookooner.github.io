---
title: "DEVICE_OBJECT.NextDevice"
ko: "같은 드라이버의 다음 장치"
kind: "field"
aliases: []
summary: "동일한 드라이버가 만든 장치 객체들의 연결에서 다음 항목을 가리킨다."
defined_in: "DEVICE_OBJECT 구조체의 멤버"
related: ["[[DEVICE_OBJECT]]"]
status: "draft"
---

## 어떻게 쓰이나

동일한 드라이버가 만든 장치 객체들의 연결에서 다음 항목을 가리킨다.

## 헷갈리는 점

같은 장치 스택의 위·아래 연결과 혼동하지 않는다.

## 확인 방법

[DEVICE_OBJECT (wdm.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_device_object)에서 구성원 표의 `NextDevice` 표기를 확인한다.
