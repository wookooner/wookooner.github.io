---
title: "LARGE_INTEGER"
ko: "64비트 정수 공용체"
kind: "struct"
aliases: []
summary: "하나의 64비트 부호 있는 값이나 상위·하위 부분으로 접근할 수 있는 Windows 정수 형식이다."
defined_in: "Windows 자료형"
related: ["[[Symbols]]"]
status: "draft"
---

## 어떻게 쓰이나

하나의 64비트 부호 있는 값이나 상위·하위 부분으로 접근할 수 있는 Windows 정수 형식이다.

## 헷갈리는 점

비트 표현만으로 값이 시간인지 바이트 오프셋인지 정해지지 않는다.

## 확인 방법

[_IRP (wdm.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_irp)에서 `LARGE_INTEGER` 표기를 확인한다.
