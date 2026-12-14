---
title: "ObIsKernelHandle"
ko: "커널 핸들 여부 확인"
kind: function
summary: "ObIsKernelHandle 루틴은 지정한 핸들이 커널 핸들인지 판별한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Object Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-obiskernelhandle"
---

## 공식 설명

> The ObIsKernelHandle routine determines whether the specified handle is a kernel handle.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Handle` | in | The handle to check. |  |

## 반환값

ObIsKernelHandle returns TRUE if Handle is a kernel handle and FALSE otherwise.

## 출처

- Microsoft Learn: [ObIsKernelHandle](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-obiskernelhandle)
