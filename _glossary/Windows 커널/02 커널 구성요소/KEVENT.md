---
title: "KEVENT"
ko: "커널 이벤트 객체 구조체"
kind: "struct"
aliases: []
summary: "신호 상태를 설정하거나 기다릴 수 있는 커널 이벤트 객체의 저장 형식이다."
defined_in: "Windows 커널 동기화"
related: ["[[Executive]]"]
status: "draft"
---

## 어떻게 쓰이나

신호 상태를 설정하거나 기다릴 수 있는 커널 이벤트 객체의 저장 형식이다.

## 헷갈리는 점

구조체의 주소와 사용자 모드 이벤트 핸들은 다르다.

## 확인 방법

[DEVICE_OBJECT (wdm.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_device_object)에서 `KEVENT` 표기를 확인한다.
