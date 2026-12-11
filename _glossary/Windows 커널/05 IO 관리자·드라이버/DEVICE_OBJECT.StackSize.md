---
title: "DEVICE_OBJECT.StackSize"
ko: "요청에 필요한 I/O 스택 위치 수"
kind: "field"
aliases: []
summary: "이 장치로 보낼 IRP가 필요로 하는 I/O 스택 위치의 개수를 나타낸다."
defined_in: "DEVICE_OBJECT 구조체의 멤버"
related: ["[[DEVICE_OBJECT]]"]
status: "draft"
---

## 어떻게 쓰이나

이 장치로 보낼 IRP가 필요로 하는 I/O 스택 위치의 개수를 나타낸다.

## 헷갈리는 점

CPU가 사용하는 커널 스택의 바이트 크기가 아니다.

## 확인 방법

[DEVICE_OBJECT (wdm.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_device_object)에서 구성원 표의 `StackSize` 표기를 확인한다.
