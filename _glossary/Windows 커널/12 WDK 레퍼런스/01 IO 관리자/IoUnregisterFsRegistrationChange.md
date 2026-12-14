---
title: "IoUnregisterFsRegistrationChange"
ko: "등록 변경 알림 등록 해제"
kind: function
summary: "IoUnregisterFsRegistrationChange 루틴은 파일 시스템 필터 드라이버의 파일 시스템 등록 변경 알림 루틴을 등록 해제한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iounregisterfsregistrationchange"
---

## 공식 설명

> The IoUnregisterFsRegistrationChange routine unregisters file system filter driver's file system registration change notification routine.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | < DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DriverObject` | in | Pointer to the driver object for the filter driver. |  |
| `DriverNotificationRoutine` | in | A pointer to the PDRIVER_FS_NOTIFICATION routine, which the file system calls when it registers or unregisters itself. |  |

## 출처

- Microsoft Learn: [IoUnregisterFsRegistrationChange](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iounregisterfsregistrationchange)
