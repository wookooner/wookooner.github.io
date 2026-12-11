---
title: "DEVICE_OBJECT.Characteristics"
ko: "장치 특성 비트"
kind: "field"
aliases: []
summary: "장치의 추가 특성을 나타내는 플래그 집합이다."
defined_in: "DEVICE_OBJECT 구조체의 멤버"
related: ["[[DEVICE_OBJECT]]"]
status: "draft"
---

## 어떻게 쓰이나

장치의 추가 특성을 나타내는 플래그 집합이다.

## 헷갈리는 점

같은 구조체의 Flags와 비트 정의를 서로 바꾸어 읽지 않는다.

## 확인 방법

[DEVICE_OBJECT (wdm.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_device_object)에서 구성원 표의 `Characteristics` 표기를 확인한다.
