---
title: "ZwAllocateLocallyUniqueId"
ko: "LUID 할당"
kind: function
summary: "ZwAllocateLocallyUniqueId 루틴은 로컬 고유 식별자(LUID)를 할당한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-zwallocatelocallyuniqueid"
---

## 공식 설명

> The ZwAllocateLocallyUniqueId routine allocates a locally unique identifier (LUID).

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Luid` |  |  |  |

## 반환값

ZwAllocateLocallyUniqueId returns STATUS_SUCCESS if the operation succeeds or the appropriate NTSTATUS value if the operation fails.

## 출처

- Microsoft Learn: [ZwAllocateLocallyUniqueId](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-zwallocatelocallyuniqueid)
