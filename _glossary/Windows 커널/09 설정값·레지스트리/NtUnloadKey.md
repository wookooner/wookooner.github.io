---
title: "NtUnloadKey"
ko: "레지스트리 하이브 언로드"
kind: "function"
aliases: []
summary: "로드된 하이브를 레지스트리 네임스페이스에서 분리한다."
defined_in: "NT 레지스트리 서비스"
related: ["[[Configuration Manager]]"]
status: "draft"
---

## 어떻게 쓰이나

로드된 하이브를 레지스트리 네임스페이스에서 분리한다.

## 헷갈리는 점

프로세스가 자기 키 핸들 하나를 닫는 작업이 아니다.

## 확인 방법

수집 문헌 008번(「The Windows Registry Adventure #4: Hives and the registry layout」)에서 이 용례를 확인할 수 있다. 배경: [Windows 레지스트리 개요](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry).
