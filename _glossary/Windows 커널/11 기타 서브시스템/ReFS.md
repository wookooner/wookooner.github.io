---
title: "ReFS"
ko: "복원 파일 시스템"
kind: "concept"
aliases: ["Resilient File System"]
summary: "Windows에서 무결성과 복원성을 고려해 설계된 파일 시스템 형식이다."
defined_in: "Windows 파일·네트워크 경로"
related: ["[[File system driver]]"]
status: "draft"
---

## 어떻게 쓰이나

Windows에서 무결성과 복원성을 고려해 설계된 파일 시스템 형식이다.

## 헷갈리는 점

같은 볼륨 위의 모든 데이터가 자동으로 별도 백업된다는 뜻은 아니다.

## 확인 방법

수집한 시스템 모듈 색인의 `refs.sys` 행에서 파일 시스템 이름 `ReFS`를 확인한다. 일반 코드의 변수명 `refs`는 이 용어가 아니다. [Microsoft ReFS 개요](https://learn.microsoft.com/en-us/windows-server/storage/refs/refs-overview).
