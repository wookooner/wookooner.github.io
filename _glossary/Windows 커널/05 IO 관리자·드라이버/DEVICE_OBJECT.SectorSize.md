---
title: "DEVICE_OBJECT.SectorSize"
ko: "장치 섹터 크기"
kind: "field"
aliases: []
summary: "해당되는 장치에 대해 섹터 크기를 바이트로 나타낸다."
defined_in: "DEVICE_OBJECT 구조체의 멤버"
related: ["[[DEVICE_OBJECT]]"]
status: "draft"
---

## 어떻게 쓰이나

해당되는 장치에 대해 섹터 크기를 바이트로 나타낸다.

## 헷갈리는 점

I/O 버퍼 주소 정렬 요건과 다른 필드다.

## 확인 방법

[DEVICE_OBJECT (wdm.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_device_object)에서 구성원 표의 `SectorSize` 표기를 확인한다.
