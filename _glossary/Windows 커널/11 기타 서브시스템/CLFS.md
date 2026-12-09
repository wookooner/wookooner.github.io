---
title: "CLFS"
ko: "공통 로그 파일 시스템"
kind: component
aliases: ["Common Log File System", "clfs.sys", ".blf"]
summary: "Common Log File System. 트랜잭션 로그용 범용 로그 파일 시스템. 커널 드라이버 clfs.sys가 .blf 로그 파일을 해석한다."
defined_in: "C:\\Windows\\System32\\drivers\\clfs.sys"
related: ["[[LPE]]", "[[Registry hive]]", "[[Patch diffing]]"]
status: draft
---

## 어떻게 쓰이나

- 기본 로그 파일(`.blf`)과 컨테이너 파일로 구성된다. 사용자 모드 API는 `CreateLogFile` 등(clfsw32.dll).
- 커널 트랜잭션 관리자, 일부 서비스가 내부적으로 쓴다.

## 헷갈리는 점

- **일반 사용자가 만든 로그 파일을 커널 드라이버가 해석**하는 구조라, 실제 공격에 쓰인 [[LPE]] 0-day가 여러 번 보고되었다(복잡한 파일 형식 파서 버그).
- Microsoft가 로그 파일 무결성 검사(HMAC) 강화를 발표했다(적용 버전·기본값 확인 필요).

## 확인 방법

- WinDbg: `lm m clfs`
