---
title: "CSRSS"
ko: "클라이언트·서버 런타임 서브시스템"
kind: "component"
aliases: ["Client Server Runtime Subsystem"]
summary: "Windows 서브시스템의 일부 기능을 담당하는 사용자 모드 시스템 프로세스다."
defined_in: "Windows 서브시스템"
related: ["[[Process Manager]]"]
status: "draft"
autolink: false
---

## 어떻게 쓰이나

Windows 서브시스템의 일부 기능을 담당하는 사용자 모드 시스템 프로세스다.

## 헷갈리는 점

중요 시스템 프로세스라고 커널 모드에서 실행되는 것은 아니다.

## 확인 방법

수집 문헌 029번(「R.I.P ROP: CET Internals in Windows 20H1」)에서 이 용례를 확인할 수 있다. 배경: [Windows 프로세스와 스레드](https://learn.microsoft.com/en-us/windows/win32/procthread/processes-and-threads).
