---
title: "NtQuerySystemInformation"
ko: "시스템 정보 질의"
kind: "function"
aliases: []
summary: "지정한 시스템 정보 클래스에 맞는 시스템 수준 정보를 반환한다."
defined_in: "Windows NT 서비스"
related: ["[[Process Manager]]"]
status: "draft"
---

## 어떻게 쓰이나

지정한 시스템 정보 클래스에 맞는 시스템 수준 정보를 반환한다.

## 헷갈리는 점

모든 클래스가 같은 구조체나 같은 길이의 결과를 반환하지 않는다.

## 확인 방법

수집 문헌 020번(「Fooling the Sandbox: A Chrome-atic Escape」)에서 이 용례를 확인할 수 있다. 배경: [Windows 프로세스와 스레드](https://learn.microsoft.com/en-us/windows/win32/procthread/processes-and-threads).
