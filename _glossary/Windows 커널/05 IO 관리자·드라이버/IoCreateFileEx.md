---
title: "IoCreateFileEx"
ko: "확장 I/O 생성 문맥을 받는 파일 열기"
kind: "function"
aliases: []
summary: "추가 생성 매개변수 및 대상 지정 등에 쓰는 드라이버 생성 문맥을 함께 전달할 수 있는 커널 루틴이다."
defined_in: "NT 파일 서비스"
related: ["[[FILE_OBJECT]]"]
status: "draft"
---

## 어떻게 쓰이나

추가 생성 매개변수 및 대상 지정 등에 쓰는 드라이버 생성 문맥을 함께 전달할 수 있는 커널 루틴이다.

## 헷갈리는 점

사용자 모드 CreateFile에 단순히 Ex 접미사를 붙인 함수가 아니다.

## 확인 방법

수집 문헌 001번(「Windows Kernel Logic Bug Class: Access Mode Mismatch in IO Manager」)에서 이 용례를 확인할 수 있다. 배경: [Windows 프로세스와 스레드](https://learn.microsoft.com/en-us/windows/win32/procthread/processes-and-threads).
