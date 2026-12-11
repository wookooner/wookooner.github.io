---
title: "FltCreateFileEx"
ko: "파일 객체도 받을 수 있는 미니필터 열기"
kind: "function"
aliases: []
summary: "파일을 열거나 만들면서 필요에 따라 열린 파일 객체에 대한 포인터도 받는 필터 관리자 루틴이다."
defined_in: "NT 파일 서비스"
related: ["[[FILE_OBJECT]]"]
status: "draft"
---

## 어떻게 쓰이나

파일을 열거나 만들면서 필요에 따라 열린 파일 객체에 대한 포인터도 받는 필터 관리자 루틴이다.

## 헷갈리는 점

FltCreateFile과 달리 핸들 이외의 반환 자원 수명도 구분해야 한다.

## 확인 방법

수집 문헌 001번(「Windows Kernel Logic Bug Class: Access Mode Mismatch in IO Manager」)에서 이 용례를 확인할 수 있다. 배경: [Windows 프로세스와 스레드](https://learn.microsoft.com/en-us/windows/win32/procthread/processes-and-threads).
