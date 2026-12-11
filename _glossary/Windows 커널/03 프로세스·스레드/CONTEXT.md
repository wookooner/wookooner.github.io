---
title: "CONTEXT"
ko: "스레드 레지스터 문맥 구조체"
kind: "struct"
aliases: []
summary: "아키텍처별 레지스터 상태를 선택적으로 저장·전달하는 Windows 구조체다."
defined_in: "Windows 스레드·예외 처리"
related: ["[[System thread]]"]
status: "draft"
autolink: false
---

## 어떻게 쓰이나

아키텍처별 레지스터 상태를 선택적으로 저장·전달하는 Windows 구조체다.

## 헷갈리는 점

임의의 드라이버가 붙인 객체 컨텍스트와 구분하며 유효한 멤버는 플래그에 따라 달라진다.

## 확인 방법

수집한 문헌 029번에서 스레드 문맥을 가리키는 대문자 `CONTEXT`와 일반 명사 *context*를 구분한다. [Microsoft의 x64 CONTEXT 정의](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-context)에서 `ContextFlags`와 레지스터 멤버를 함께 본다.
