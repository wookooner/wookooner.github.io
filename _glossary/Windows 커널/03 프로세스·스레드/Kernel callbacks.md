---
title: "커널 콜백"
ko: "Kernel callbacks"
kind: concept
aliases: ["Kernel callbacks", "PsSetCreateProcessNotifyRoutineEx", "PsSetCreateThreadNotifyRoutine", "PsSetLoadImageNotifyRoutine", "ObRegisterCallbacks", "CmRegisterCallbackEx", "Notify routine"]
summary: "프로세스 생성, 스레드 생성, 이미지 로드, 핸들 열기, 레지스트리 작업 때 드라이버에게 알려주는 등록식 알림."
related: ["[[Process Manager]]", "[[Configuration Manager]]", "[[DriverUnload]]", "[[BYOVD]]"]
status: draft
---

## 주요 콜백

| 등록 함수 | 알려주는 사건 |
|---|---|
| `PsSetCreateProcessNotifyRoutineEx` | 프로세스 생성·종료 (생성을 막을 수도 있음) |
| `PsSetCreateThreadNotifyRoutine` | 스레드 생성·종료 |
| `PsSetLoadImageNotifyRoutine` | 이미지(EXE/DLL/드라이버) 로드 |
| `ObRegisterCallbacks` | 프로세스·스레드 핸들 열기/복제 (요청 권한을 깎을 수 있음) |
| `CmRegisterCallbackEx` | 레지스트리 작업 ([[Configuration Manager]]) |

## 어떻게 쓰이나

- 백신·EDR이 이 콜백으로 시스템을 감시한다. 예: `lsass.exe` 핸들 열기 요청에서 메모리 읽기 권한을 제거.
- 드라이버를 내릴 때([[DriverUnload]]) 반드시 등록을 해제해야 한다. 안 그러면 해제된 코드로 콜백이 불려 [[Bug check]].

## 헷갈리는 점

- `PsSetCreateProcessNotifyRoutineEx`, `ObRegisterCallbacks`는 서명 플래그(`/INTEGRITYCHECK` 링크 옵션)가 있는 드라이버만 쓸 수 있다.
- 공격 쪽에서는 [[BYOVD]]로 커널 쓰기를 얻은 뒤 이 콜백 목록을 지워 EDR을 끄는 사례가 보고된다.

## 확인 방법

- 콜백 배열은 비공개 심볼(`nt!PspCreateProcessNotifyRoutine` 등)이라 빌드별로 확인한다.
