---
title: "SeAppendPrivileges"
ko: "액세스 상태에 권한 추가"
kind: function
summary: "SeAppendPrivileges 루틴은 액세스 상태 구조체의 권한 집합에 추가 권한을 덧붙인다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Security Reference Monitor]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-seappendprivileges"
---

## 공식 설명

> The SeAppendPrivileges routine appends additional privileges to the privilege set in an access state structure.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `AccessState` | in, out | Pointer to a caller-allocated ACCESS_STATE structure representing the current access request. |  |
| `Privileges` | in | Pointer to a caller-allocated PRIVILEGE_SET structure containing the privileges to be added. |  |

## 반환값

Return code Description STATUS_SUCCESS The append operation succeeded.

## 출처

- Microsoft Learn: [SeAppendPrivileges](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-seappendprivileges)
