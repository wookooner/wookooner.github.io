---
title: "IoRegisterFsRegistrationChangeEx"
ko: "파일 시스템 등록 변경 알림 등록"
kind: function
summary: "IoRegisterFsRegistrationChangeEx 루틴은 파일 시스템이 활성 파일 시스템으로 등록하거나 등록 해제할 때마다 호출될 파일 시스템 필터 드라이버의 알림 루틴을 등록한다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ioregisterfsregistrationchangeex"
---

## 공식 설명

> The IoRegisterFsRegistrationChangeEx routine registers a file system filter driver's notification routine to be called whenever a file system registers or unregisters itself as an active file system.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= APC_LEVEL |
| 최소 지원 | This routine is only available on the Update Rollup for Windows 2000 Service Pack 4 (SP4) operating system. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DriverObject` | in | Pointer to the driver object for the file system filter driver. |  |
| `DriverNotificationRoutine` | in | A pointer to the PDRIVER_FS_NOTIFICATION routine, which the file system calls when it registers or unregisters itself. |  |

## 반환값

IoRegisterFsRegistrationChangeEx returns one of the following values: Return code Description STATUS_SUCCESS The notification routine was successfully registered.

## 출처

- Microsoft Learn: [IoRegisterFsRegistrationChangeEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ioregisterfsregistrationchangeex)
