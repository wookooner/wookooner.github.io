---
title: "ZwOpenProcessTokenEx"
ko: "프로세스 토큰 열기(확장)"
kind: function
summary: "ZwOpenProcessTokenEx 루틴은 프로세스와 연결된 액세스 토큰을 연다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Process Manager]]"
related: ["[[ACL]]", "[[PsDereferencePrimaryToken]]", "[[ZwClose]]", "[[ZwOpenThreadTokenEx]]", "[[ACCESS_MASK]]", "[[DACL]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwopenprocesstokenex"
---

## 공식 설명

> The ZwOpenProcessTokenEx routine opens the access token associated with a process.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows XP |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ProcessHandle` | in | Handle to the process whose access token is to be opened. |  |
| `DesiredAccess` | in | ACCESS_MASK structure specifying the requested types of access to the access token. | [[ACL]], [[ACCESS_MASK]], [[DACL]] |
| `HandleAttributes` | in | Attributes for the access token handle. |  |
| `TokenHandle` | out | Pointer to a caller-allocated variable that receives a handle to the newly opened access token. |  |

## 반환값

ZwOpenProcessTokenEx returns STATUS_SUCCESS or an appropriate error status.

## 출처

- Microsoft Learn: [ZwOpenProcessTokenEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwopenprocesstokenex)
