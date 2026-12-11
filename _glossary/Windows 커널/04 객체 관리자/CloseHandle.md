---
title: "CloseHandle"
ko: "Win32 핸들 닫기"
kind: "function"
aliases: []
summary: "호출자가 소유한 열린 커널 객체 핸들을 닫는 Win32 함수다."
defined_in: "Windows 객체 핸들"
related: ["[[HANDLE]]"]
status: "draft"
---

## 어떻게 쓰이나

호출자가 소유한 열린 커널 객체 핸들을 닫는 Win32 함수다.

## 헷갈리는 점

핸들 하나를 닫아도 다른 참조가 남으면 객체는 계속 존재할 수 있다.

## 확인 방법

수집 문헌 019번(「My Blind Date with CVE-2025-29824」)에서 이 용례를 확인할 수 있다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/windows-kernel-mode-object-manager).
