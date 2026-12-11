---
title: "NtQueryInformationProcess"
ko: "프로세스 정보 질의"
kind: "function"
aliases: []
summary: "지정한 프로세스의 정보를 정보 클래스별 형식으로 읽는다."
defined_in: "Windows NT 서비스"
related: ["[[Process Manager]]"]
status: "draft"
---

## 어떻게 쓰이나

지정한 프로세스의 정보를 정보 클래스별 형식으로 읽는다.

## 헷갈리는 점

시스템 전체에 대한 질의와 대상 핸들의 범위가 다르다.

## 확인 방법

수집 문헌 031번(「Understanding a New Mitigation: Module Tampering Protection」)에서 이 용례를 확인할 수 있다. 배경: [Windows 프로세스와 스레드](https://learn.microsoft.com/en-us/windows/win32/procthread/processes-and-threads).
