---
title: "IoIsOperationSynchronous"
ko: "동기 작업 여부 확인"
kind: function
summary: "IoIsOperationSynchronous 함수에 대해 설명한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[I/O Manager]]"
related: ["[[IRP]]", "[[IoBuildSynchronousFsdRequest]]", "[[IoCreateFile]]", "[[IoCreateFileEx]]", "[[IoCreateFileSpecifyDeviceObjectHint]]", "[[NtCreateFile]]", "[[NtQueryInformationFile]]", "[[NtSetInformationFile]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ioisoperationsynchronous"
---

## 공식 설명

> Learn more about the IoIsOperationSynchronous function.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Irp` | in | Pointer to the IRP for the operation. |  |

## 반환값

IoIsOperationSynchronous returns TRUE if the operation is synchronous, otherwise FALSE.

## 출처

- Microsoft Learn: [IoIsOperationSynchronous](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ioisoperationsynchronous)
