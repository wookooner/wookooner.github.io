---
title: "ULONG_PTR"
ko: "포인터 정밀도의 부호 없는 정수"
kind: "type"
aliases: []
summary: "포인터 값을 손실 없이 담을 수 있도록 대상 아키텍처의 포인터 폭을 따르는 정수다."
defined_in: "Windows SDK·WDK 기본 형식"
related: ["[[WDK]]"]
status: "draft"
---

## 어떻게 쓰이나

포인터 값을 손실 없이 담을 수 있도록 대상 아키텍처의 포인터 폭을 따르는 정수다.

## 헷갈리는 점

형식이 정수이므로 값만 보고 유효한 주소라고 판단할 수 없다.

## 확인 방법

수집 문헌 008번(「The Windows Registry Adventure #4: Hives and the registry layout」)에서 이 용례를 확인할 수 있다. 배경: [Windows 데이터 형식](https://learn.microsoft.com/en-us/windows/win32/winprog/windows-data-types).
