---
title: "DEVICE_OBJECT.Vpb"
ko: "볼륨 매개변수 블록 포인터"
kind: "field"
aliases: []
summary: "해당되는 저장 장치에서 장치와 탑재된 볼륨의 관계를 설명하는 VPB를 참조한다."
defined_in: "DEVICE_OBJECT 구조체의 멤버"
related: ["[[DEVICE_OBJECT]]"]
status: "draft"
---

## 어떻게 쓰이나

해당되는 저장 장치에서 장치와 탑재된 볼륨의 관계를 설명하는 VPB를 참조한다.

## 헷갈리는 점

모든 종류의 장치에서 의미 있는 파일 시스템 볼륨이 존재하는 것은 아니다.

## 확인 방법

[DEVICE_OBJECT (wdm.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_device_object)에서 구성원 표의 `Vpb` 표기를 확인한다.
