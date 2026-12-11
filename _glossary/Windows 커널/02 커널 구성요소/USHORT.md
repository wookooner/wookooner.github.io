---
title: "USHORT"
ko: "16비트 부호 없는 정수"
kind: "type"
aliases: []
summary: "Windows 구조체에서 16비트 크기의 길이·번호·비트 필드 등에 사용한다."
defined_in: "Windows SDK·WDK 기본 형식"
related: ["[[WDK]]"]
status: "draft"
---

## 어떻게 쓰이나

Windows 구조체에서 16비트 크기의 길이·번호·비트 필드 등에 사용한다.

## 헷갈리는 점

값이 바이트 단위인지 원소 개수인지는 선언만으로 알 수 없다.

## 확인 방법

[DEVICE_OBJECT (wdm.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_device_object)에서 `USHORT` 표기를 확인한다.
