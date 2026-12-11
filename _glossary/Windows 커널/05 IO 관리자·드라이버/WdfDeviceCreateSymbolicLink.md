---
title: "WdfDeviceCreateSymbolicLink"
ko: "장치 심볼릭 링크 생성"
kind: "function"
aliases: []
summary: "장치 객체에 도달할 수 있는 심볼릭 링크 이름을 만든다."
defined_in: "WDF 장치·드라이버 API"
related: ["[[WDF]]"]
status: "draft"
---

## 어떻게 쓰이나

장치 객체에 도달할 수 있는 심볼릭 링크 이름을 만든다.

## 헷갈리는 점

새 장치 객체를 생성하거나 장치 인터페이스 클래스를 등록하는 호출이 아니다.

## 확인 방법

[Driver security checklist - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/driversecurity/driver-security-checklist)에서 `WdfDeviceCreateSymbolicLink` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfdevice/nf-wdfdevice-wdfdevicecreatesymboliclink).
