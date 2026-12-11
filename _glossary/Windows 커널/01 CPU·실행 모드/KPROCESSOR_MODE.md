---
title: "KPROCESSOR_MODE"
ko: "프로세서 접근 모드 형식"
kind: "type"
aliases: []
summary: "커널 인터페이스에서 UserMode나 KernelMode 같은 모드 값을 전달하는 형식이다."
defined_in: "WDK 실행 모드 구분"
related: ["[[PreviousMode]]"]
status: "draft"
---

## 어떻게 쓰이나

커널 인터페이스에서 UserMode나 KernelMode 같은 모드 값을 전달하는 형식이다.

## 헷갈리는 점

형식 이름, 그 값, 그리고 값을 보관하는 RequestorMode 필드는 서로 다르다.

## 확인 방법

[_IRP (wdm.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_irp)에서 `KPROCESSOR_MODE` 표기를 확인한다.
