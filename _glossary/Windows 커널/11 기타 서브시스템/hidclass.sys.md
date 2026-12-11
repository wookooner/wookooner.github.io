---
title: "hidclass.sys"
ko: "HID 클래스 드라이버"
kind: "file"
aliases: []
summary: "HID 클라이언트와 전송 미니드라이버 사이에 공통 클래스 인터페이스를 제공한다."
defined_in: "Windows 장치 스택"
related: ["[[Device stack]]"]
status: "draft"
---

## 어떻게 쓰이나

HID 클라이언트와 전송 미니드라이버 사이에 공통 클래스 인터페이스를 제공한다.

## 헷갈리는 점

하나의 USB 버스에 한정된 구성요소가 아니다.

## 확인 방법

[HID Architecture - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/hid/hid-architecture)에서 `hidclass.sys` 표기를 확인한다.
