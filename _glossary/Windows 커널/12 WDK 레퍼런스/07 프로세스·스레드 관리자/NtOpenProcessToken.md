---
title: "NtOpenProcessToken"
ko: "프로세스 토큰 열기"
kind: function
summary: "NtOpenProcessToken 루틴은 프로세스와 연결된 액세스 토큰을 열고 해당 토큰에 접근할 수 있는 핸들을 반환한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Process Manager]]"
related: ["[[ACL]]", "[[PsDereferencePrimaryToken]]", "[[ZwClose]]", "[[NtOpenProcessTokenEx]]", "[[ACCESS_MASK]]", "[[DACL]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntopenprocesstoken"
---

## 공식 설명

> The NtOpenProcessToken routine opens the access token associated with a process, and returns a handle that can be used to access that token.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ProcessHandle` | in | Handle to the process whose access token is to be opened. |  |
| `DesiredAccess` | in | ACCESS_MASK structure specifying the requested types of access to the access token. | [[ACL]], [[ACCESS_MASK]], [[DACL]] |
| `TokenHandle` | out | Pointer to a caller-allocated variable that receives a handle to the newly opened access token. |  |

## 반환값

NtOpenProcessToken returns STATUS_SUCCESS or an appropriate error status.

## 출처

- Microsoft Learn: [NtOpenProcessToken](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntopenprocesstoken)
