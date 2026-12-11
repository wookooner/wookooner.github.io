---
title: "IoCreateFile"
ko: "커널용 파일 열기"
kind: function
aliases: ["IopCreateFile", "IoCreateFileSpecifyDeviceObjectHint", "FltCreateFile", "FltCreateFileEx2", "IO_STOP_ON_SYMLINK", "IO_OPEN_TARGET_DIRECTORY", "IoCreateFile*", "FltCreateFile*"]
summary: "커널 모드 전용 파일 열기 함수. 시스템 콜 전이 없이 현재 스레드의 PreviousMode를 쓰고, Options 플래그로 검사 방식을 바꾼다."
defined_in: "ntoskrnl.exe · 익스포트 (IoCreateFile은 wdm.h, IoCreateFileEx는 ntddk.h)"
related: ["[[CreateFile]]", "[[IO_NO_PARAMETER_CHECKING]]", "[[IO_FORCE_ACCESS_CHECK]]", "[[OBJECT_ATTRIBUTES]]", "[[ObOpenObjectByName]]", "[[ECP]]", "[[Access mode mismatch]]", "[[OPEN_PACKET]]", "[[OBJ_FORCE_ACCESS_CHECK]]", "[[FltCreateFileEx]]", "[[IoCreateFileEx]]"]
status: draft
---

## 어떻게 쓰이나

- 인자는 `NtCreateFile`과 거의 같고, 끝에 `CreateFileType`, `InternalParameters`, **`Options`**가 더 있다. `IoCreateFileEx`는 `DriverContext`(→ [[ECP]], 장치 힌트)도 받는다.
- `NtCreateFile`/`ZwCreateFile`과 마찬가지로 내부 함수 `IopCreateFile` → [[ObOpenObjectByName]]으로 간다.
- 주요 Options: [[IO_NO_PARAMETER_CHECKING]], [[IO_FORCE_ACCESS_CHECK]], `IO_STOP_ON_SYMLINK`(NTFS 심볼릭 링크를 만나면 `STATUS_STOPPED_ON_SYMLINK`로 멈춤 → [[Reparse point]]), `IO_OPEN_TARGET_DIRECTORY`(이름 바꾸기 대상의 부모 디렉터리 열기).
- 미니필터는 `FltCreateFile`/`FltCreateFileEx(2)`를 쓴다. 성질은 같다. → [[Minifilter]]

## 헷갈리는 점

- 시스템 콜이 아니라서 PreviousMode가 안 바뀐다. 사용자 요청 처리 중 부르면 UserMode 그대로라서 커널 포인터를 넘기면 실패한다. 그래서 INPC를 쓰는데, 그러면 보안 검사까지 꺼진다. → [[Access mode mismatch]]
- **`IoCreateFileEx`와 `FltCreateFile*`는 항상 INPC를 켠 것처럼 동작한다**(P0 글: 문서에 없음, MSRC 글: 확인).
- 사용자 요청을 대신해 열 때는 [[OBJECT_ATTRIBUTES]]에 `OBJ_FORCE_ACCESS_CHECK`도 넣는다(현재 MS 문서 권고).

## 확인 방법

- 드라이버 import 테이블에서 `IoCreateFile*`/`FltCreateFile*` 검색 → 호출부의 Options·Attributes 인자 확인.
- `bp nt!IopCreateFile`
