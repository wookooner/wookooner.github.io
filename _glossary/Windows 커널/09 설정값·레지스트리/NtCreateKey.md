---
title: "NtCreateKey"
ko: "레지스트리 키 생성·열기"
kind: "function"
aliases: []
summary: "객체 이름과 요청 권한에 따라 키를 생성하거나 기존 키를 열고 핸들을 반환한다."
defined_in: "NT 레지스트리 서비스"
related: ["[[Configuration Manager]]"]
status: "draft"
---

## 어떻게 쓰이나

객체 이름과 요청 권한에 따라 키를 생성하거나 기존 키를 열고 핸들을 반환한다.

## 헷갈리는 점

새로 생성됐는지 기존 키가 열렸는지는 동작 결과를 따로 봐야 한다.

## 확인 방법

수집 문헌 007번(「The Windows Registry Adventure #3: Learning resources」)에서 이 용례를 확인할 수 있다. 배경: [Windows 레지스트리 개요](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry).
