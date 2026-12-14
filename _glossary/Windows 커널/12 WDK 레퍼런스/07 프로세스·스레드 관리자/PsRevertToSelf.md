---
title: "PsRevertToSelf"
ko: "클라이언트 가장 종료"
kind: function
summary: "PsRevertToSelf 루틴은 호출 스레드의 클라이언트 가장을 끝낸다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-psreverttoself"
---

## 공식 설명

> The PsRevertToSelf routine ends the calling thread's impersonation of a client.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows XP |

## 출처

- Microsoft Learn: [PsRevertToSelf](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-psreverttoself)
