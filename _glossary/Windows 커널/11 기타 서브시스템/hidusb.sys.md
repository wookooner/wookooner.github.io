---
title: "hidusb.sys"
ko: "USB HID 전송 드라이버"
kind: "file"
aliases: []
summary: "USB로 연결된 HID 장치와 HID 클래스 계층을 중개한다."
defined_in: "Windows 장치 스택"
related: ["[[Device stack]]"]
status: "draft"
---

## 어떻게 쓰이나

USB로 연결된 HID 장치와 HID 클래스 계층을 중개한다.

## 헷갈리는 점

HID 클래스 공통 기능을 제공하는 hidclass.sys와 다르다.

## 확인 방법

수집한 「Windows 구성 요소별 파일 색인」의 `hidusb.sys` 표기와 대조한다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/introduction-to-device-objects).
