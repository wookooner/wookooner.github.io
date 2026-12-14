---
title: "ZwOpenThreadTokenEx"
ko: "스레드 토큰 열기(확장)"
kind: function
summary: "ZwOpenThreadTokenEx 루틴은 스레드와 연결된 액세스 토큰을 연다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Process Manager]]"
related: ["[[ACL]]", "[[PsDereferencePrimaryToken]]", "[[ZwClose]]", "[[ZwOpenProcessTokenEx]]", "[[ACCESS_MASK]]", "[[DACL]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwopenthreadtokenex"
---

## 공식 설명

> The ZwOpenThreadTokenEx routine opens the access token associated with a thread.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows XP |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ThreadHandle` | in | Handle to the thread whose access token is to be opened. |  |
| `DesiredAccess` | in | ACCESS_MASK structure specifying the requested types of access to the access token. | [[ACL]], [[ACCESS_MASK]], [[DACL]] |
| `OpenAsSelf` | in | Boolean value specifying whether the access check is to be made against the security context of the thread calling ZwOpenThreadTokenEx or against the security context of the process for the calling thread. |  |
| `HandleAttributes` | in | Attributes for the created handle. |  |
| `TokenHandle` | out | Pointer to a caller-allocated variable that receives a handle to the newly opened access token. |  |

## 반환값

ZwOpenThreadTokenEx returns STATUS_SUCCESS or an appropriate error status.

## 출처

- Microsoft Learn: [ZwOpenThreadTokenEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwopenthreadtokenex)
