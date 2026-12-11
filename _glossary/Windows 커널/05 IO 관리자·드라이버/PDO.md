---
title: "PDO"
ko: "물리 장치 객체"
kind: "component"
aliases: ["Physical device object"]
summary: "버스 드라이버가 열거한 자식 장치 인스턴스를 나타내는 장치 객체다."
defined_in: "Windows 장치 스택"
related: ["[[Device stack]]"]
status: "draft"
---

## 어떻게 쓰이나

버스 드라이버가 열거한 자식 장치 인스턴스를 나타내는 장치 객체다.

## 헷갈리는 점

물리라는 이름과 달리 실제 하드웨어가 없는 가상 버스에도 PDO가 있을 수 있다.

## 확인 방법

[Acpi.sys (Windows ACPI Driver) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/acpi-driver)에서 `PDO` 표기를 확인한다.
