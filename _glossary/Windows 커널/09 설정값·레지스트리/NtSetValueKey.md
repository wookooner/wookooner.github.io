---
title: "NtSetValueKey"
ko: "레지스트리 값 쓰기"
kind: "function"
aliases: []
summary: "열린 키에 이름과 형식을 지정해 값을 기록한다."
defined_in: "NT 레지스트리 서비스"
related: ["[[Configuration Manager]]"]
status: "draft"
---

## 어떻게 쓰이나

열린 키에 이름과 형식을 지정해 값을 기록한다.

## 헷갈리는 점

값 형식과 실제로 넘긴 데이터 길이를 각각 읽어야 한다.

## 확인 방법

수집 문헌 054번(「The Windows Registry Adventure #7: Attack surface」)에서 이 용례를 확인할 수 있다. 배경: [Windows 레지스트리 개요](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry).
