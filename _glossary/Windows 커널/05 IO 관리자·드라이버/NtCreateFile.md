---
title: "NtCreateFile"
ko: "NT 파일 생성·열기 서비스"
kind: "function"
aliases: []
summary: "객체 속성·접근 권한·생성 조건을 받아 파일 또는 장치를 열거나 만들고 핸들과 I/O 상태를 돌려준다."
defined_in: "NT 파일 서비스"
related: ["[[FILE_OBJECT]]"]
status: "draft"
---

## 어떻게 쓰이나

객체 속성·접근 권한·생성 조건을 받아 파일 또는 장치를 열거나 만들고 핸들과 I/O 상태를 돌려준다.

## 헷갈리는 점

Win32 CreateFile과 추상화 수준·매개변수·오류 반환 규약이 다르다.

## 확인 방법

수집 문헌 001번(「Windows Kernel Logic Bug Class: Access Mode Mismatch in IO Manager」)에서 이 용례를 확인할 수 있다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntcreatefile).
