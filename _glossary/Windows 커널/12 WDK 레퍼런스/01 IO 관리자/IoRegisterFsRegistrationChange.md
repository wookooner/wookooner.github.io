---
title: "IoRegisterFsRegistrationChange"
ko: "파일 시스템 등록 변경 알림 등록"
kind: function
summary: "IoRegisterFsRegistrationChange 함수에 대해 설명한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[I/O Manager]]"
related: ["[[IoRegisterFileSystem]]", "[[IoRegisterFsRegistrationChangeEx]]", "[[IoUnregisterFileSystem]]", "[[IoUnregisterFsRegistrationChange]]", "[[DRIVER_FS_NOTIFICATION]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ioregisterfsregistrationchange"
---

## 공식 설명

> Learn more about the IoRegisterFsRegistrationChange function.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | < DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DriverObject` | in | Pointer to the driver object for the FS filter driver. |  |
| `DriverNotificationRoutine` | in | A pointer to the PDRIVER_FS_NOTIFICATION routine, which the file system calls when it registers or unregisters itself. | [[DRIVER_FS_NOTIFICATION]] |

## 반환값

IoRegisterFsRegistrationChange returns an NTSTATUS value such as one of the following. | Return code | Description | | ----------- | ----------- | | STATUS_SUCCESS | The notification routine was successfully registered. | | STATUS_INSUFFICIENT_RESOURCES | A notification packet couldn't be…

## 출처

- Microsoft Learn: [IoRegisterFsRegistrationChange](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ioregisterfsregistrationchange)
