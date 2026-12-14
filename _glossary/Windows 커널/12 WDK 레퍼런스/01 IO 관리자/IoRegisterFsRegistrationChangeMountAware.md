---
title: "IoRegisterFsRegistrationChangeMountAware"
ko: "마운트 인식 등록 변경 알림 등록"
kind: function
summary: "IoRegisterFsRegistrationChangeMountAware 루틴은 파일 시스템 필터 드라이버의 알림 루틴을 등록한다. 이 알림 루틴은 파일 시스템이 활성 파일 시스템으로 등록하거나 등록 해제할 때마다 호출된다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ioregisterfsregistrationchangemountaware"
---

## 공식 설명

> The IoRegisterFsRegistrationChangeMountAware routine registers a file system filter driver's notification routine. This notification routine is called whenever a file system registers or unregisters itself as an active file system.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | < DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | The IoRegisterFsRegistrationChangeMountAware routine is Windows 7 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DriverObject` | in | A pointer to the driver object for the file system filter driver. |  |
| `DriverNotificationRoutine` | in | A pointer to the PDRIVER_FS_NOTIFICATION routine, which the file system calls when it registers or unregisters itself. |  |
| `SynchronizeWithMounts` | in | If set to TRUE, this routine ensures no mount operations are in progress when making notification callbacks. |  |

## 반환값

Returns one of the following NTSTATUS values: Return code Description STATUS_SUCCESS The notification routine was successfully registered.

## 출처

- Microsoft Learn: [IoRegisterFsRegistrationChangeMountAware](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ioregisterfsregistrationchangemountaware)
