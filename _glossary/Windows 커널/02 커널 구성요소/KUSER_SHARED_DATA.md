---
title: "KUSER_SHARED_DATA"
ko: "커널·사용자 공유 데이터 페이지"
kind: struct
decl: ntddk
aliases: ["_KUSER_SHARED_DATA", "SharedUserData"]
summary: "커널과 모든 사용자 프로세스가 같이 보는 고정 주소의 공유 페이지. 시간·버전 같은 정보가 들어 있다."
defined_in: "ntoskrnl.exe · 공개 구조체 (ntddk.h)"
related: ["[[Virtual memory]]", "[[KASLR]]"]
status: draft
---

## 어떻게 쓰이나

- 사용자 모드 주소 `0x7FFE0000`(읽기 전용), x64 커널 모드 주소 `0xFFFFF78000000000`.
- 시스템 시간, OS 버전, 프로세서 기능 플래그 등을 시스템 콜 없이 읽게 해준다. 사용자 모드에선 `SharedUserData`.

## 헷갈리는 점

- 주소가 고정이라 옛 익스플로잇에서 "알려진 커널 주소"로 쓰였다. 최근 빌드에선 커널 쪽 고정 매핑이 읽기 전용으로 바뀌는 등 완화가 있다(버전별 확인).

## 확인 방법

- WinDbg: `dt nt!_KUSER_SHARED_DATA 0xFFFFF78000000000`
