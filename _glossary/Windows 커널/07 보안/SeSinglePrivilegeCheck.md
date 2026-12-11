---
title: "SeSinglePrivilegeCheck"
ko: "단일 특권 보유 검사"
kind: "function"
aliases: []
summary: "주어진 특권과 접근 모드를 바탕으로 단일 특권 검사를 수행하는 커널 지원 루틴이다."
defined_in: "Windows 권한 검사"
related: ["[[SePrivilegeCheck]]"]
status: "draft"
---

## 어떻게 쓰이나

주어진 특권과 접근 모드를 바탕으로 단일 특권 검사를 수행하는 커널 지원 루틴이다.

## 헷갈리는 점

특권 집합을 인수로 받는 SePrivilegeCheck와 구별한다.

## 확인 방법

[Windows Kernel-Mode Security Reference Monitor - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/windows-kernel-mode-security-reference-monitor)에서 `SeSinglePrivilegeCheck` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-sesingleprivilegecheck).
