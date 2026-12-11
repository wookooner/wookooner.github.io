---
title: "CDB"
ko: "SCSI 명령 기술 블록"
kind: "concept"
aliases: ["Command descriptor block"]
summary: "SCSI 작업 코드와 관련 매개변수를 나타내는 명령 바이트열이다."
defined_in: "Windows 스토리지 스택"
related: ["[[File system driver]]"]
status: "draft"
autolink: false
---

## 어떻게 쓰이나

SCSI 작업 코드와 관련 매개변수를 나타내는 명령 바이트열이다.

## 헷갈리는 점

명령을 전달하는 요청 블록 전체나 실제 데이터 버퍼가 아니다.

## 확인 방법

[Windows 스토리지 드라이버 구조](https://learn.microsoft.com/en-us/windows-hardware/drivers/storage/storage-driver-architecture)에서 `SRBs with CDBs`를 찾는다. 바깥쪽 요청 블록과 그 안에 담긴 명령을 구별한다.
