---
title: "SIZE_T"
ko: "크기 표현용 포인터 정밀도 정수"
kind: "type"
aliases: []
summary: "바이트 수 등을 표현하는 부호 없는 정수로 대상 아키텍처의 포인터 폭을 따른다."
defined_in: "Windows SDK·WDK 기본 형식"
related: ["[[WDK]]"]
status: "draft"
---

## 어떻게 쓰이나

바이트 수 등을 표현하는 부호 없는 정수로 대상 아키텍처의 포인터 폭을 따른다.

## 헷갈리는 점

Windows x64에서 32비트 ULONG과 크기가 다를 수 있다.

## 확인 방법

수집 문헌 001번(「Windows Kernel Logic Bug Class: Access Mode Mismatch in IO Manager」)에서 이 용례를 확인할 수 있다. 배경: [Windows 데이터 형식](https://learn.microsoft.com/en-us/windows/win32/winprog/windows-data-types).
