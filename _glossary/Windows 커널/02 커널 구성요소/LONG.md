---
title: "LONG"
ko: "32비트 부호 있는 긴 정수"
kind: "type"
aliases: []
summary: "Windows에서 부호가 있는 32비트 정수를 표현한다."
defined_in: "Windows SDK·WDK 기본 형식"
related: ["[[WDK]]"]
status: "draft"
autolink: false
---

## 어떻게 쓰이나

Windows에서 부호가 있는 32비트 정수를 표현한다.

## 헷갈리는 점

이름에 LONG이 들어가도 x64에서 64비트가 되지 않는다.

## 확인 방법

[_IRP 구조체 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_irp)의 `AssociatedIrp.IrpCount` 선언에서 `LONG`을 확인한다. 영어 형용사 *long*과 구분한다.
