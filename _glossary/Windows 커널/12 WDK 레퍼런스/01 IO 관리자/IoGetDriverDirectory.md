---
title: "IoGetDriverDirectory"
ko: "드라이버 디렉터리 핸들 조회"
kind: function
summary: "드라이버가 파일을 읽고 쓸 수 있는 디스크 디렉터리의 핸들을 반환한다. 해당 디렉터리의 파일은 특정 드라이버 객체에 적용된다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[DRIVER_OBJECT]]", "[[NtOpenFile]]", "[[ZwCreateFile]]", "[[ZwClose]]", "[[IO_STATUS_BLOCK]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetdriverdirectory"
---

## 공식 설명

> Returns a handle to a directory on disk from which the driver can read and write files. The files in that directory apply to a specific driver object.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 10, version 1803 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DriverObject` | _In_ | A pointer to the driver object (DRIVER_OBJECT structure) of the calling driver. | [[DRIVER_OBJECT]] |
| `DirectoryType` | _In_ | A _DRIVER_DIRECTORY_TYPE-type value that indicates the type of requested directory. |  |
| `Flags` | _In_ | Must be 0. |  |
| `DriverDirectoryHandle` | _Out_ | A pointer to a variable that receives a HANDLE to the requested driver directory. |  |

## 반환값

Returns an appropriate NTSTATUS value.

## 출처

- Microsoft Learn: [IoGetDriverDirectory](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetdriverdirectory)
