---
title: "BOOLEAN"
ko: "WDK 바이트 논리형"
kind: "type"
aliases: []
summary: "Windows 커널 인터페이스에서 참·거짓을 표현하는 1바이트 형식이다."
defined_in: "Windows SDK·WDK 기본 형식"
related: ["[[WDK]]"]
status: "draft"
---

## 어떻게 쓰이나

Windows 커널 인터페이스에서 참·거짓을 표현하는 1바이트 형식이다.

## 헷갈리는 점

Win32의 4바이트 BOOL과 구조체 배치가 다를 수 있다.

## 확인 방법

[Developing Keyboard and Mouse HID Client Drivers - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/hid/keyboard-and-mouse-hid-client-drivers)에서 `BOOLEAN` 표기를 확인한다.
