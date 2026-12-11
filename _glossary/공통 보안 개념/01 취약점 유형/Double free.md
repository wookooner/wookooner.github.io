---
title: "Double free"
ko: "중복 메모리 해제"
kind: "bugclass"
aliases: ["이중 해제"]
summary: "같은 자원에 대한 해제를 두 번 수행하는 수명 관리 오류다."
defined_in: "메모리 수명·동시성"
related: ["[[Reference count]]"]
status: "draft"
---

## 어떻게 쓰이나

같은 자원에 대한 해제를 두 번 수행하는 수명 관리 오류다.

## 헷갈리는 점

이미 반환한 메모리에 접근하는 use-after-free와 다른 오류다. 두 문제가 한 코드에 함께 나타날 수는 있다.

## 확인 방법

수집 문헌 119번(「USBFuzz: A Framework for Fuzzing USB Drivers by Device Emulation」)에서 이 용례를 확인할 수 있다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/windows-kernel-mode-memory-manager).
