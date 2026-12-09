---
title: "특권 (Privilege)"
ko: "Privilege"
kind: concept
aliases: ["Privilege", "특권", "SeDebugPrivilege", "SeImpersonatePrivilege", "SeLoadDriverPrivilege", "SeTcbPrivilege", "SeBackupPrivilege", "SeRestorePrivilege", "SeTakeOwnershipPrivilege", "SeAssignPrimaryTokenPrivilege", "SEP_TOKEN_PRIVILEGES"]
summary: "ACL과 별개로, 시스템 전체에 영향을 주는 특정 작업을 허락하는 권리. 토큰에 목록으로 들어 있다."
related: ["[[TOKEN]]", "[[Access check]]", "[[Impersonation]]", "[[Security Reference Monitor]]"]
status: draft
---

## 어떻게 쓰이나

- 권한 상승에서 중요한 특권: `SeDebugPrivilege`(다른 프로세스 열기), `SeImpersonatePrivilege`([[Impersonation|가장]]), `SeLoadDriverPrivilege`(드라이버 로드), `SeTcbPrivilege`, `SeBackupPrivilege`/`SeRestorePrivilege`(ACL 무시 읽기/쓰기), `SeTakeOwnershipPrivilege`, `SeAssignPrimaryTokenPrivilege`.
- 토큰 안에서는 Present(가지고 있음) / Enabled(켜져 있음) 비트맵으로 관리된다(`_SEP_TOKEN_PRIVILEGES`).
- 커널 확인: `SeSinglePrivilegeCheck`, `SePrivilegeCheck`. 사용자 모드: `AdjustTokenPrivileges`로 켜기.

## 헷갈리는 점

- 가지고 있어도 **꺼져(disabled) 있으면** 쓸 수 없다. 프로그램이 필요할 때 켠다.
- 관리자 계정의 UAC 필터 토큰에는 위험한 특권 대부분이 빠져 있다.
- 익스플로잇 글의 "토큰 특권 비트를 모두 켠다" 기법은 `_SEP_TOKEN_PRIVILEGES`를 커널 쓰기로 바꾸는 것이다.

## 확인 방법

- 명령: `whoami /priv`; WinDbg: `!token`
