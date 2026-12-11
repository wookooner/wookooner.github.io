---
title: "NtQueryKey"
ko: "레지스트리 키 정보 질의"
kind: "function"
aliases: []
summary: "열린 키의 이름·메타데이터 등을 요청한 정보 클래스에 맞춰 반환한다."
defined_in: "NT 레지스트리 서비스"
related: ["[[Configuration Manager]]"]
status: "draft"
---

## 어떻게 쓰이나

열린 키의 이름·메타데이터 등을 요청한 정보 클래스에 맞춰 반환한다.

## 헷갈리는 점

특정 값의 데이터를 읽는 NtQueryValueKey와 대상이 다르다.

## 확인 방법

수집 문헌 052번(「The Windows Registry Adventure #5: The regf file format」)에서 이 용례를 확인할 수 있다. 배경: [Windows 레지스트리 개요](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry).
