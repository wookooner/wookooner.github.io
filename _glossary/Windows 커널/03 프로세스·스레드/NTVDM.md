---
title: "NTVDM"
ko: "NT 가상 DOS 컴퓨터"
kind: "component"
aliases: ["NT Virtual DOS Machine"]
summary: "일부 32비트 Windows에서 구형 DOS 및 16비트 프로그램을 지원한 호환 구성요소다."
defined_in: "Windows 서브시스템"
related: ["[[Process Manager]]"]
status: "draft"
---

## 어떻게 쓰이나

일부 32비트 Windows에서 구형 DOS 및 16비트 프로그램을 지원한 호환 구성요소다.

## 헷갈리는 점

현대 x64 Windows에 같은 구성이 있다고 가정하지 않는다.

## 확인 방법

수집 문헌 064번(「ZDI-CAN-12671: Windows Kernel DoS/Privilege Escalation via a NULL Pointer Deref」)에서 이 용례를 확인할 수 있다. 배경: [Windows 프로세스와 스레드](https://learn.microsoft.com/en-us/windows/win32/procthread/processes-and-threads).
