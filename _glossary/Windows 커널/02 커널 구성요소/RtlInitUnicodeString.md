---
title: "RtlInitUnicodeString"
ko: "유니코드 문자열 기술자 초기화"
kind: "function"
aliases: []
summary: "호출자가 준 원본 문자열을 참조하도록 UNICODE_STRING의 길이와 버퍼를 설정한다."
defined_in: "Windows 문자열 지원"
related: ["[[UNICODE_STRING]]"]
status: "draft"
---

## 어떻게 쓰이나

호출자가 준 원본 문자열을 참조하도록 UNICODE_STRING의 길이와 버퍼를 설정한다.

## 헷갈리는 점

원본 내용을 담을 독립 버퍼를 새로 할당하거나 복제하는 동작이 아니다.

## 확인 방법

수집 문헌 001번(「Windows Kernel Logic Bug Class: Access Mode Mismatch in IO Manager」)에서 이 용례를 확인할 수 있다. 배경: [Windows 데이터 형식](https://learn.microsoft.com/en-us/windows/win32/winprog/windows-data-types).
