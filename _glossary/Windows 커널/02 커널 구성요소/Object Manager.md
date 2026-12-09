---
title: "Object Manager"
ko: "객체 관리자"
kind: component
aliases: ["객체 관리자"]
summary: "커널 객체의 생성·이름·핸들·참조 카운트·보안을 관리하는 실행부 구성요소. 함수 접두사 Ob."
defined_in: "ntoskrnl.exe · Ob* 함수"
related: ["[[Kernel object]]", "[[HANDLE]]", "[[OBJECT_HEADER]]", "[[OBJECT_TYPE]]", "[[Object namespace]]", "[[Reference count]]"]
status: draft
---

## 어떻게 쓰이나

- 프로세스, 스레드, 파일, 이벤트, 레지스트리 키, 토큰, 장치 등 거의 모든 커널 자원이 "객체"다. → [[Kernel object]]
- 객체 이름은 `\Device\...` 같은 [[Object namespace|네임스페이스]]에 걸린다.
- 사용자는 [[HANDLE|핸들]]로 객체를 가리키고, 열 때 [[Access check|접근 검사]]가 일어난다.
- 객체 수명은 [[Reference count|참조 카운트]]로 관리된다.

## 헷갈리는 점

- 객체 "헤더"([[OBJECT_HEADER]])와 "본체"(예: [[EPROCESS|_EPROCESS]])는 메모리에서 붙어 있지만 다른 구조체다.

## 확인 방법

- WinDbg: `!object \`, `!object \ObjectTypes`; 도구: [[WinObj]]
