---
title: "NtSetInformationProcess"
ko: "프로세스 속성 설정"
kind: "function"
aliases: []
summary: "지정한 프로세스 정보 클래스에 해당하는 속성을 변경한다."
defined_in: "Windows NT 서비스"
related: ["[[Process Manager]]"]
status: "draft"
---

## 어떻게 쓰이나

지정한 프로세스 정보 클래스에 해당하는 속성을 변경한다.

## 헷갈리는 점

조회 가능하다고 같은 속성을 변경할 권한까지 있는 것은 아니다.

## 확인 방법

수집 문헌 029번(「R.I.P ROP: CET Internals in Windows 20H1」)에서 이 용례를 확인할 수 있다. 배경: [Windows 프로세스와 스레드](https://learn.microsoft.com/en-us/windows/win32/procthread/processes-and-threads).
