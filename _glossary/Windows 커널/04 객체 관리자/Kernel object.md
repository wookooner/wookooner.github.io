---
title: "커널 객체"
ko: "Kernel object"
kind: concept
aliases: ["Kernel object", "Object", "커널 오브젝트"]
summary: "Object Manager가 관리하는 커널 자원. 프로세스, 스레드, 파일, 이벤트, 토큰, 레지스트리 키 등."
related: ["[[Object Manager]]", "[[OBJECT_HEADER]]", "[[OBJECT_TYPE]]", "[[HANDLE]]", "[[Reference count]]"]
status: draft
---

## 어떻게 쓰이나

- 메모리 배치: [[OBJECT_HEADER]] 바로 뒤에 객체 본체(예: [[EPROCESS|_EPROCESS]], `_FILE_OBJECT`)가 온다.
- 객체마다 종류([[OBJECT_TYPE]]), 이름(선택), 보안 설명자, [[Reference count|참조 카운트]]가 있다.
- 사용자 모드는 [[HANDLE|핸들]]로, 커널 모드는 포인터로 다룬다.

## 헷갈리는 점

- "커널 객체"(Object Manager 객체)와 [[win32k.sys]]의 GUI 객체(창, 메뉴 = USER 객체), GDI 객체는 관리 방식이 다르다.
- 드라이버의 [[DRIVER_OBJECT]], [[DEVICE_OBJECT]]도 커널 객체다.

## 확인 방법

- `!object <주소>`, `!object \ObjectTypes`(종류 목록)
