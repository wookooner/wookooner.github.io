---
title: "NtOpenThreadToken"
ko: "스레드 토큰 열기"
kind: function
summary: "NtOpenThreadToken 루틴은 스레드와 연결된 액세스 토큰을 열고 해당 토큰에 접근할 수 있는 핸들을 반환한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Process Manager]]"
related: ["[[ACL]]", "[[NtOpenThreadTokenEx]]", "[[PsDereferencePrimaryToken]]", "[[ZwClose]]", "[[ZwOpenProcessTokenEx]]", "[[ACCESS_MASK]]", "[[DACL]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntopenthreadtoken"
---

## 공식 설명

> The NtOpenThreadToken routine opens the access token associated with a thread, and returns a handle that can be used to access that token.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows XP |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ThreadHandle` | in | Handle to the thread whose access token is to be opened. |  |
| `DesiredAccess` | in | ACCESS_MASK structure specifying the requested types of access to the access token. | [[ACL]], [[ACCESS_MASK]], [[DACL]] |
| `OpenAsSelf` | in | Boolean value specifying whether the access check is to be made against the security context of the thread calling NtOpenThreadToken or against the security context of the process for the calling thread. |  |
| `TokenHandle` | out | Pointer to a caller-allocated variable that receives a handle to the newly opened access token. |  |

## 반환값

NtOpenThreadToken returns STATUS_SUCCESS or an appropriate error status.

## 출처

- Microsoft Learn: [NtOpenThreadToken](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntopenthreadtoken)
