---
title: "EX_PUSH_LOCK"
ko: "푸시 잠금 구조체"
kind: type
decl: wdm
aliases: []
summary: "커널에서 공유 또는 배타 접근을 조율하는 경량 잠금 형식이다."
defined_in: "wdm.h · #define EX_PUSH_LOCK ULONG_PTR (내부 구조는 비공개)"
related: ["[[Executive]]"]
status: "draft"
---

## 어떻게 쓰이나

커널에서 공유 또는 배타 접근을 조율하는 경량 잠금 형식이다.

## 헷갈리는 점

보호하는 데이터와 잠금 상태를 보관하는 구조체는 구별한다.

## 확인 방법

수집 문헌 024번(「Thread and Process State Change」)에서 이 용례를 확인할 수 있다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/windows-kernel-mode-object-manager).
