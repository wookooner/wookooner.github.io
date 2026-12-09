---
title: _TOKEN
ko: 액세스 토큰
kind: struct
aliases: [Access token, 액세스 토큰, 토큰]
summary: 프로세스·스레드가 "누구로서, 어떤 권한으로" 실행되는지를 담은 커널 객체.
defined_in: ntoskrnl.exe · 비공개 구조체 (Security Reference Monitor 소관)
related: ["[[EPROCESS]]", "[[SID]]", "[[Privilege]]", "[[Integrity level]]", "[[Access check]]", "[[Impersonation]]", "[[Token stealing]]"]
status: draft
---

## 어떻게 쓰이나

- 담긴 정보: 사용자 [[SID]]와 그룹 SID들, [[Privilege|특권(Privilege)]] 목록, [[Integrity level|무결성 수준]], 토큰 종류(Primary / Impersonation), 세션 ID 등.
- 프로세스마다 기본(Primary) 토큰이 하나 있고 [[EPROCESS|_EPROCESS]]의 `Token` 필드가 가리킨다.
- 스레드는 [[Impersonation|가장(Impersonation)]] 중일 때만 자기 토큰을 따로 가진다.
- 객체를 열 때 커널은 [[Access check]]에서 이 토큰과 대상 객체의 [[Security descriptor]]를 비교해 허용 여부를 정한다.

## 헷갈리는 점

- 같은 사용자라도 토큰이 여러 개일 수 있다. 예: UAC 때문에 관리자 계정도 평소엔 필터된(Medium) 토큰, "관리자 권한으로 실행" 시엔 High 토큰.
- 사용자 모드에서 `OpenProcessToken`으로 받는 토큰 핸들과 커널의 `_TOKEN`은 같은 객체다. 핸들 → 객체 관계 ([[HANDLE]]).
- 권한 상승 글에 자주 나오는 [[Token stealing|토큰 탈취]]는 `_EPROCESS.Token` 값을 SYSTEM 프로세스의 토큰으로 바꿔치는 기법이다.

## 확인 방법

- `!token` — 현재 스레드/프로세스 토큰, `!token <주소>`
- `dt nt!_TOKEN`
