---
title: "NtEnumerateValueKey"
ko: "키의 값 열거"
kind: "function"
aliases: []
summary: "열린 키에 속한 값을 인덱스별로 조회한다."
defined_in: "NT 레지스트리 서비스"
related: ["[[Configuration Manager]]"]
status: "draft"
---

## 어떻게 쓰이나

열린 키에 속한 값을 인덱스별로 조회한다.

## 헷갈리는 점

하위 키 이름을 열거하는 NtEnumerateKey와 대상이 다르다.

## 확인 방법

수집 문헌 054번(「The Windows Registry Adventure #7: Attack surface」)에서 이 용례를 확인할 수 있다. 배경: [Windows 레지스트리 개요](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry).
