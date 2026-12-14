---
title: "DRIVER_FS_NOTIFICATION"
ko: "파일 시스템 등록 알림 콜백"
kind: function
summary: "PDRIVER_FS_NOTIFICATION 형식의 루틴은 파일 시스템이 IoRegisterFileSystem 또는 IoUnregisterFileSystem을 사용하여 자신을 등록하거나 등록 해제할 때 운영 체제가 호출한다."
defined_in: "각 드라이버가 구현 (프로토타입: ntifs.h)"
decl: driver_impl
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nc-ntifs-driver_fs_notification"
---

## 공식 설명

> A PDRIVER_FS_NOTIFICATION-typed routine is called by the operating system when a file system registers or unregisters itself by using IoRegisterFileSystem or IoUnregisterFileSystem.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DeviceObject` | in | A pointer to a file system device object for which the notification was called. |  |
| `FsActive` | in | A Boolean value that indicates whether the file system has registered (TRUE) or unregistered (FALSE) itself as an active file system. |  |

## 출처

- Microsoft Learn: [DRIVER_FS_NOTIFICATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nc-ntifs-driver_fs_notification)
