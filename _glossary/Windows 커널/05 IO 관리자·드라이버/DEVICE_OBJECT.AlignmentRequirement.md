---
title: "DEVICE_OBJECT.AlignmentRequirement"
ko: "장치 버퍼 정렬 요건"
kind: "field"
aliases: []
summary: "이 장치의 데이터 전송에 필요한 버퍼 주소 정렬 조건을 인코딩한다."
defined_in: "DEVICE_OBJECT 구조체의 멤버"
related: ["[[DEVICE_OBJECT]]"]
status: "draft"
---

## 어떻게 쓰이나

이 장치의 데이터 전송에 필요한 버퍼 주소 정렬 조건을 인코딩한다.

## 헷갈리는 점

섹터 크기나 I/O 요청의 총 바이트 수를 나타내지 않는다.

## 확인 방법

[DEVICE_OBJECT (wdm.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_device_object)에서 구성원 표의 `AlignmentRequirement` 표기를 확인한다.
