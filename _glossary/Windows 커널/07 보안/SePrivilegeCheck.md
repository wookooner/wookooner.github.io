---
title: "SePrivilegeCheck"
ko: "특권 보유 검사"
kind: function
aliases: []
summary: "호출자 토큰에 특정 특권이 켜져 있는지 검사하는 함수. AccessMode가 KernelMode면 검사 없이 통과한다."
defined_in: "ntoskrnl.exe · 익스포트 (WDK 헤더에 선언)"
related: ["[[Privilege]]", "[[SECURITY_SUBJECT_CONTEXT]]", "[[Security Reference Monitor]]", "[[SecAC and MemAC]]", "[[Access mode mismatch]]", "[[SeSinglePrivilegeCheck]]"]
status: draft
decl: ntifs
---

## 어떻게 쓰이나

- `SePrivilegeCheck(PrivilegeSet, SubjectContext, AccessMode)`: `PRIVILEGE_SET`에 적은 특권이 [[SECURITY_SUBJECT_CONTEXT]]의 토큰에 있는지 본다.
- 간단한 버전: `SeSinglePrivilegeCheck(PrivilegeValue, PreviousMode)`. 현재 스레드 기준으로 특권 하나만 본다.
- 드라이버가 "관리자만 쓰는 기능"을 만들 때 흔히 쓴다(예: `SeLoadDriverPrivilege`, `SeTcbPrivilege` 확인). → [[Privilege]]

## 헷갈리는 점

- 모드 인자에 KernelMode를 넘기면 무조건 TRUE다. 사용자 요청인데 KernelMode를 넘기는 코드는 특권 검사를 건너뛴다. → [[Access mode mismatch]]

## 확인 방법

- 드라이버 import에서 `SeSinglePrivilegeCheck`/`SePrivilegeCheck`를 찾고, 모드 인자가 `ExGetPreviousMode()`/`Irp->RequestorMode`인지 상수 KernelMode인지 확인.

## 공식 레퍼런스 (Microsoft Learn)

> The SePrivilegeCheck routine determines whether a specified set of privileges is enabled in the subject's access token.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

### 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `RequiredPrivileges` | in, out | Pointer to a PRIVILEGE_SET structure. | [[특권 (Privilege)]] |
| `SubjectSecurityContext` | in | Pointer to the subject's captured security context. |  |
| `AccessMode` | in | The access mode to use for the privilege check. | [[PreviousMode]], [[PreviousMode]], [[AccessMode]] |

### 반환값

SePrivilegeCheck returns TRUE if all specified privileges are held by the subject, FALSE otherwise.

### 출처

- Microsoft Learn: [SePrivilegeCheck](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-seprivilegecheck)
