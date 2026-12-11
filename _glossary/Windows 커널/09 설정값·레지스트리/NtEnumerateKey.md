---
title: "NtEnumerateKey"
ko: "하위 키 열거"
kind: "function"
aliases: []
summary: "열린 키 바로 아래의 하위 키를 인덱스별로 조회한다."
defined_in: "NT 레지스트리 서비스"
related: ["[[Configuration Manager]]"]
status: "draft"
---

## 어떻게 쓰이나

열린 키 바로 아래의 하위 키를 인덱스별로 조회한다.

## 헷갈리는 점

키의 값 목록을 열거하거나 모든 자손을 재귀적으로 찾는 단일 호출이 아니다.

## 확인 방법

수집 문헌 053번(「The Windows Registry Adventure #6: Kernel-mode objects」)에서 이 용례를 확인할 수 있다. 배경: [Windows 레지스트리 개요](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry).
