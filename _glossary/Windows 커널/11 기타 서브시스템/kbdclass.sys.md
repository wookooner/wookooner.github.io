---
title: "kbdclass.sys"
ko: "키보드 클래스 드라이버"
kind: "file"
aliases: []
summary: "하위 입력 경로에서 올라온 키보드 입력을 클래스 수준에서 처리하는 시스템 드라이버다."
defined_in: "Windows 장치 스택"
related: ["[[Device stack]]"]
status: "draft"
---

## 어떻게 쓰이나

하위 입력 경로에서 올라온 키보드 입력을 클래스 수준에서 처리하는 시스템 드라이버다.

## 헷갈리는 점

PS/2 포트 처리와 모든 키보드의 클래스 처리는 같은 기능이 아니다.

## 확인 방법

[Developing Keyboard and Mouse HID Client Drivers - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/hid/keyboard-and-mouse-hid-client-drivers)에서 `kbdclass.sys` 표기를 확인한다.
