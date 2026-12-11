---
title: "Call stack"
ko: "호출 스택"
kind: "concept"
aliases: []
summary: "현재 실행 위치에 도달한 함수 호출의 연속을 나타낸다."
defined_in: "Windows 디버그·빌드"
related: ["[[Symbols]]"]
status: "draft"
---

## 어떻게 쓰이나

현재 실행 위치에 도달한 함수 호출의 연속을 나타낸다.

## 헷갈리는 점

IRP마다 쌓이는 IO_STACK_LOCATION 목록과는 별개다.

## 확인 방법

수집 문헌 008번(「The Windows Registry Adventure #4: Hives and the registry layout」)에서 이 용례를 확인할 수 있다. 배경: [Microsoft PE 형식 명세](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format).
