---
title: "SeAccessCheckFromState"
ko: "상태 기반 액세스 검사"
kind: function
summary: "SeAccessCheckFromState 함수에 대해 설명한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Security Reference Monitor]]"
related: ["[[SeAccessCheck]]", "[[SeAccessCheckFromStateEx]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-seaccesscheckfromstate"
---

## 공식 설명

> Learn more about the SeAccessCheckFromState function.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SecurityDescriptor` | in |  |  |
| `PrimaryTokenInformation` | in |  |  |
| `ClientTokenInformation` | in_opt |  |  |
| `DesiredAccess` | in |  |  |
| `PreviouslyGrantedAccess` | in |  |  |
| `Privileges` | out |  |  |
| `GenericMapping` | in |  |  |
| `AccessMode` | in |  |  |
| `GrantedAccess` | out |  |  |
| `AccessStatus` | out |  |  |

## 반환값

SeAccessCheckFromState returns TRUE if access is allowed; it returns FALSE if access is not allowed.

## 출처

- Microsoft Learn: [SeAccessCheckFromState](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-seaccesscheckfromstate)
