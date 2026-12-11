---
title: "WDFDRIVER"
ko: "WDF 드라이버 핸들"
kind: "type"
aliases: []
summary: "프레임워크가 관리하는 드라이버 객체를 식별하는 핸들이다."
defined_in: "WDF 객체 모델"
related: ["[[WDF]]"]
status: "draft"
---

## 어떻게 쓰이나

프레임워크가 관리하는 드라이버 객체를 식별하는 핸들이다.

## 헷갈리는 점

WDM의 DRIVER_OBJECT를 직접 가리키는 구조체 포인터가 아니다.

## 확인 방법

[DriverEntry for WDF Drivers Routine - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/wdf/driverentry-for-kmdf-drivers)에서 `WDFDRIVER` 표기를 확인한다.
