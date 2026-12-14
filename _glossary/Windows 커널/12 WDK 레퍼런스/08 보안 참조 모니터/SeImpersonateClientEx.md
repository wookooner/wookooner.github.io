---
title: "SeImpersonateClientEx"
ko: "클라이언트 가장"
kind: function
summary: "스레드가 사용자를 가장(impersonate)하게 한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Security Reference Monitor]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-seimpersonateclientex"
---

## 공식 설명

> The SeImpersonateClientEx routine causes a thread to impersonate a user.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ClientContext` | in | Pointer to the user's security client context. |  |
| `ServerThread` | in, optional | Pointer to the thread that is to impersonate the user. |  |

## 반환값

SeImpersonateClientEx returns an appropriate NTSTATUS value, such as the following: Return code Description STATUS_SUCCESS The impersonation attempt succeeded.

## 출처

- Microsoft Learn: [SeImpersonateClientEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-seimpersonateclientex)
