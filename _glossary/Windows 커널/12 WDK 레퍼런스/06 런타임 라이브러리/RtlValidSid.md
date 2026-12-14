---
title: "RtlValidSid"
ko: "SID 유효성 검사"
kind: function
summary: "RtlValidSid 루틴은 개정 번호가 알려진 범위 안에 있고 하위 권한 수가 최대값보다 작은지 확인하여 보안 식별자(SID)의 유효성을 검사한다."
defined_in: "ntifs.h · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode)"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlvalidsid"
---

## 공식 설명

> The RtlValidSid routine validates a security identifier (SID) by verifying that the revision number is within a known range and that the number of subauthorities is less than the maximum.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode) |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Sid` | in | Pointer to the SID structure to validate. |  |

## 반환값

RtlValidSid returns TRUE if the security descriptor is valid, FALSE otherwise.

## 출처

- Microsoft Learn: [RtlValidSid](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlvalidsid)
