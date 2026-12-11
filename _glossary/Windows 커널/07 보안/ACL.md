---
title: "ACL"
ko: "접근 제어 목록"
kind: "struct"
aliases: ["Access control list"]
summary: "접근 허용·거부 또는 감사 규칙을 담는 ACE의 목록이다."
defined_in: "Windows 보안 설명자"
related: ["[[Security descriptor]]"]
status: "draft"
autolink: false
---

## 어떻게 쓰이나

접근 허용·거부 또는 감사 규칙을 담는 ACE의 목록이다.

## 헷갈리는 점

ACL은 목록의 형식이고 DACL과 SACL은 그 목록이 맡는 역할이다.

## 확인 방법

[Windows Kernel-Mode Security Reference Monitor - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/windows-kernel-mode-security-reference-monitor)에서 `ACL` 표기를 확인한다.
