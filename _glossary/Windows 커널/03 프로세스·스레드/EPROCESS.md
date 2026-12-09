---
title: _EPROCESS
ko: 실행부 프로세스 블록
kind: struct
aliases: [PEPROCESS, EPROCESS 구조체]
summary: 프로세스 하나를 나타내는 커널 객체. 프로세스에 대한 거의 모든 정보가 여기에 매달려 있다.
defined_in: ntoskrnl.exe · 비공개 구조체 (WDK 헤더엔 불투명 포인터 PEPROCESS만 노출)
related: ["[[KPROCESS]]", "[[TOKEN]]", "[[ActiveProcessLinks]]", "[[HANDLE_TABLE]]", "[[PEB]]", "[[Process Manager]]"]
status: draft
---

## 어떻게 쓰이나

- 프로세스가 생성되면 [[Process Manager]]가 `_EPROCESS`를 하나 할당한다. "프로세스 객체" = `_EPROCESS`.
- 맨 앞 필드 `Pcb`가 [[KPROCESS|_KPROCESS]]다. 스케줄링 등 커널 계층이 쓰는 부분.
- 자주 나오는 필드
  - `UniqueProcessId` — PID
  - `ActiveProcessLinks` — 모든 프로세스를 잇는 이중 연결 리스트 ([[ActiveProcessLinks]], [[LIST_ENTRY]])
  - `Token` — 이 프로세스의 [[TOKEN|액세스 토큰]]. `EX_FAST_REF`로 감싼 포인터라 하위 비트는 참조 카운트로 쓰인다.
  - `ObjectTable` — 핸들 테이블 ([[HANDLE_TABLE]])
  - `Peb` — 사용자 모드 [[PEB]]의 주소
  - `ImageFileName` — 실행 파일 이름 (최대 15바이트)
  - `Protection` — 보호 프로세스 여부 ([[PPL]])
- 드라이버는 필드를 직접 읽지 않고 [[PsLookupProcessByProcessId]], [[PsGetCurrentProcess]] 같은 함수로 `PEPROCESS` 포인터를 얻어 쓴다.

## 헷갈리는 점

- `_EPROCESS`(실행부, Executive) 안에 `_KPROCESS`(커널 계층)가 들어 있다. 이름 앞의 **E / K** 가 이 계층 구분이다. → [[Function prefixes]]
- `PEPROCESS` = `_EPROCESS *`. 구조체 정의가 공개되지 않아서 **필드 오프셋은 Windows 빌드마다 다르다.** 오프셋을 외우지 말고 심볼로 확인한다.
- 사용자 모드의 [[PEB]]와 다르다. PEB는 프로세스의 유저 메모리에, `_EPROCESS`는 커널 메모리에 있다.

## 확인 방법

- `dt nt!_EPROCESS` — 현재 빌드의 필드와 오프셋
- `!process 0 0` — 전체 프로세스 목록, `!process <주소> 7` — 상세
