---
title: "IoGetBootDiskInformation"
ko: "부트 디스크 정보 조회"
kind: function
summary: "IoGetBootDiskInformation 루틴은 부트 디스크와 시스템 디스크를 설명하는 정보를 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetbootdiskinformation"
---

## 공식 설명

> The IoGetBootDiskInformation routine returns information describing the boot and system disks.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `BootDiskInformation` | in, out | Pointer to a caller-allocated buffer that the routine uses to return information about the boot and system disks. |  |
| `Size` | in | Specifies the size, in bytes, of the buffer specified by BootDiskInformation. |  |

## 반환값

IoGetBootDiskInformation returns one of the following status values: Return code Description STATUS_SUCCESS The routine successfully returned the requested information in the buffer specified by BootDiskInformation.

## 출처

- Microsoft Learn: [IoGetBootDiskInformation](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetbootdiskinformation)
