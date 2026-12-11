---
title: "NtQueryValueKey"
ko: "레지스트리 값 정보 질의"
kind: "function"
aliases: []
summary: "열린 키 아래의 이름 있는 값에 대해 형식·길이·데이터 등을 조회한다."
defined_in: "NT 레지스트리 서비스"
related: ["[[Configuration Manager]]"]
status: "draft"
---

## 어떻게 쓰이나

열린 키 아래의 이름 있는 값에 대해 형식·길이·데이터 등을 조회한다.

## 헷갈리는 점

반환 버퍼의 배치는 선택한 정보 클래스에 따라 달라진다.

## 확인 방법

수집 문헌 054번(「The Windows Registry Adventure #7: Attack surface」)에서 이 용례를 확인할 수 있다. 배경: [Windows 레지스트리 개요](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry).
